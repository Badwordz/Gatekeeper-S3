/*
 * Gatekeeper S3 - secure Wi-Fi NAT router with DNS ad blocking 
 * Board: ESP32S3 Dev Module, arduino-esp32 core 3.x (ESP-IDF 5.x)
 * Library: Adafruit NeoPixel
 *
 * Pins
 *   GPIO48  RGB status / activity LED (WS2812)
 *   GPIO0   BOOT button: short press = unlock the first-start setup, hold 5 s while running = factory reset
 *
 * DNS ad blocker: the blocklist is a sorted table of 48-bit hashes in PSRAM (6 bytes per domain, room for about 1.1 million).
 * Needs Tools -> PSRAM: OPI PSRAM (N8R8/N16R8) or QSPI PSRAM (R2); without PSRAM only a tiny list fits.
 * Storage: unallocated flash behind the partition table is claimed at runtime as an extra LittleFS volume
 * (set Tools -> Flash Size to the real chip size, e.g. 8 MB). Blocklist and DNS cache are kept there
 * AES-256-CTR encrypted + HMAC-SHA256 authenticated, and stay resident in PSRAM for fast lookups.
 *
 * Building: it compiles in the Arduino IDE, but only the PlatformIO build (platformio.ini next to this file) has the tuned
 * Wi-Fi and network settings. The prebuilt web flasher images use that build.
 *
 * LED colours
 *   purple  (blinking) first start: press BOOT to unlock the setup page, then green
 *   purple  booting          blue    AP only (no upstream configured)
 *   amber   (blinking) connecting / upstream offline
 *   green   online & NAT active
 *   + traffic flicker: download = cyan/blue, upload = orange
 *   purple = firmware update in progress, red = factory reset
 */

// ---- optional features ----
#define GK_VERSION "1.1"
// WireGuard VPN uplink. Needs the Arduino library "WireGuard-ESP32" in the lib folder of the repository.
// If you do not want the VPN, or the library is not installed, set this to 0.
#define ENABLE_WIREGUARD 1
#ifndef BOARD_HAS_PSRAM
#warning "PSRAM is not enabled: Arduino Strings are then limited to 64 KB, too small for the dashboard page"
#endif
#if ENABLE_WIREGUARD
#include <WireGuard-ESP32.h>
#endif

#include <ESPmDNS.h>
#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>
#include <Update.h>
#include <LittleFS.h>
#include <lwip/sockets.h>
#include <lwip/tcpip.h>
#ifndef ESP_WIFI_MAX_CONN_NUM
#define ESP_WIFI_MAX_CONN_NUM 10
#endif
#include "esp_heap_caps.h"
#include "esp_partition.h"
#include "esp_flash.h"
#include "mbedtls/aes.h"
#include "mbedtls/md.h"
#include <Adafruit_NeoPixel.h>
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_wifi.h"
#include "esp_mac.h"
#include "esp_idf_version.h"
#include "lwip/netif.h"
#include "mbedtls/sha256.h"

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#include "esp_timer.h"
#include "freertos/idf_additions.h"


#define RGB_PIN 48
static const int RESET_PIN = 0;

Adafruit_NeoPixel rgb(1, RGB_PIN, NEO_GRB + NEO_KHZ800);

// ------------------------------------------------------------------ config
struct Cfg {
  String  staSsid, staPass;
  bool    staPmfReq = false;
  uint8_t staMinSec = 0;       // 0 = WPA2 or better, 1 = WPA2/WPA3 or better, 2 = WPA3 only
  String  dns1 = "1.1.1.1", dns2 = "8.8.8.8";
  String  apSsid, apPass;
  uint8_t apMode = 0;          // 0 = WPA3 only, 1 = WPA2/WPA3 mixed
  bool    pmfReq = true;       // only used in mixed mode (WPA3-only always requires PMF)
  uint8_t apChannel = 1;       // 1-13, follows upstream channel while connected
  String  country = "01";      // "01" = world safe, or e.g. "NL", "US", "DE"
  uint8_t wifiProtocol = 3;    // 0 b/g | 1 b/g/n 20MHz | 2 b/g/n 40MHz | 3 g/n 20MHz (no 11b) | 4 g/n 40MHz (no 11b)
  bool    hidden = false;
  uint8_t maxCli = 4;          // 1-16 in the settings; the Wi-Fi stack stops at ESP_WIFI_MAX_CONN_NUM (15 on the ESP32-S3)
  uint8_t apOct = 4;           // AP subnet 192.168.<apOct>.0/24
  int8_t  txPower = 78;        // quarter-dBm: 78 = 19.5 dBm
  uint8_t ledBright = 2;       // 0 off, 1 low, 2 medium, 3 high
  uint16_t wdMin = 0;          // reboot if upstream is down this many minutes (0 = off)
  uint16_t dhcpLeaseMin = 60;  // DHCP lease time for clients, in minutes
  String  tz = "UTC0";         // timezone for logs and NTP, e.g. "UTC0", "CET-1CEST,M3.5.0,M10.5.0/3"
  bool    adblock = false;     // DNS ad blocker (devices use this router as DNS server)
  String  allow;               // allowlist, one domain per line
  String  records;             // local DNS records, one "name ip" per line
  String  sources = "https://raw.githubusercontent.com/sjhgvr/oisd/refs/heads/main/oisd_big.txt\n";   // blocklist sources, one HTTPS URL per line
  String  srcStat;             // result of the last "update all", one line per source
  uint32_t lastUpd = 0;        // time of the last successful "update all" (browser clock, UTC seconds)
  uint8_t autoDays = 0;        // 0 = manual, else update when older than N days (runs while the dashboard is open)
  bool    vpn = false;         // WireGuard uplink
  String  vpnKey, vpnPeerKey, vpnEndpoint;
  uint16_t vpnPort = 51820;
  String  vpnIp = "10.0.0.2";
  uint8_t macMode = 0;         // 0 = off, 1 = block the listed devices, 2 = only allow the listed devices
  String  macs;                // "AA:BB:CC:DD:EE:FF optional name" per line
  String  statics;             // static DHCP: "AA:BB:CC:DD:EE:FF 192.168.x.y optional name" per line
  String  nicks;               // device nicknames: "AA:BB:CC:DD:EE:FF name" per line
  String  sched;               // schedule blocking: "AA:BB:CC:DD:EE:FF 22:00-07:00" per line
  String  staSsid2, staPass2;  // backup upstream network
  bool    qlog = false;        // DNS query log in RAM
  bool    mdns = true;         // announce router.local
  String  salt, hash;
} cfg;

Preferences prefs;
// The stock WebServer serves one connection at a time and waits up to 5 s on a connection that sends nothing. Browsers open
// such spare connections in advance, which froze every page. Here new connections are parked until their request arrives.
class QuickServer : public WebServer {
 public:
  explicit QuickServer(int port) : WebServer(port) {}
  void handleClient() override {
    for (int i = 0; i < SLOTS; i++) {                                  // accept everything that is waiting
      if (used[i]) continue;
      NetworkClient c = _server.accept();
      if (!c) break;
      c.setNoDelay(true);
      wait[i] = c; since[i] = millis(); used[i] = true;
    }
    for (int n = 0; n < SLOTS; n++) {                                  // serve one connection that has something to say, in turn
      const int i = (next + n) % SLOTS;
      if (!used[i]) continue;
      if (wait[i].available() > 0) {
        _currentClient = wait[i]; _currentStatus = HC_WAIT_READ; _statusChange = millis();
        drop(i); next = (i + 1) % SLOTS;
        WebServer::handleClient();
        return;
      }
      if (!wait[i].connected() || millis() - since[i] > 4000) drop(i);
    }
  }
 private:
  static const int SLOTS = 6;
  void drop(int i) { wait[i] = NetworkClient(); used[i] = false; }
  NetworkClient wait[SLOTS];
  uint32_t since[SLOTS] = {0};
  bool used[SLOTS] = {false};
  int next = 0;
};
QuickServer server(80);

static const uint32_t KDF_ITER   = 20000;
static const uint32_t SESSION_MS = 10UL * 60UL * 1000UL;
static const uint8_t  MAX_FAILS  = 5;
static const uint32_t LOCKOUT_MS = 5UL * 60UL * 1000UL;

String   sid, csrf, curNonce;
uint32_t sessIp = 0;                                  // the session only works from the IP that logged in
uint32_t sessLast = 0, lockUntil = 0, rebootAt = 0, reconnectAt = 0, reconnDelay = 3000;
uint8_t  fails = 0;
bool     staUp = false, natDone = false, ledForce = false, otaBusy = false;
static volatile bool dnsRunning = false;
static volatile uint32_t dnsQ = 0, dnsBlocked = 0, dnsFwd = 0, dnsTimeouts = 0, dnsLatMs = 0;
static uint32_t dnsQ0 = 0, dnsB0 = 0;                // lifetime DNS counters from earlier boots
uint32_t offlineSince = 0;
static bool staAlt = false, staSwitch = false;       // failover: which upstream is in use / a switch is pending
static uint8_t staFails = 0;
// First-start setup (captive portal): open AP "Gatekeeper-Setup-XXXX" until an admin is configured.
// Claiming the router needs a short press on the BOOT button, so only someone at the board can do it.
static bool     setupMode = false;                   // true until the setup form has been saved
static bool     setupClosed = false;                 // setup window expired: AP is off, a BOOT press restarts it
static uint32_t setupUntil = 0;                      // end of the 10 minute setup window
static uint32_t setupOkUntil = 0;                    // BOOT pressed: the form is accepted until then
static String   setupTok;                            // one-time form token (created when the page is first served)
static uint8_t  setupBad = 0;                        // rejected submissions in this setup session
static volatile uint32_t ledFlashUntil = 0;         // new-device alert
static uint64_t trDl[256], trUl[256];                // bytes per client, indexed by the last octet of its address

// ---- types used in function signatures must be declared before the first function:
// the Arduino IDE generates prototypes at the top of the file and would not know them otherwise ----
struct EncW { File f; mbedtls_aes_context aes; mbedtls_md_context_t md; uint8_t ctr[16], blk[16]; size_t nc; bool ok; uint8_t* tmp; };
struct EncR { File f; mbedtls_aes_context aes; mbedtls_md_context_t md; uint8_t ctr[16], blk[16]; size_t nc; uint8_t* tmp; };
static const int CPKT = 512;
struct CEnt { uint64_t key; uint32_t stored, ttl; uint16_t len; uint8_t pkt[CPKT]; };


// ------------------------------------------------------------------ log ring
static const int LOGN = 24;
String logRing[LOGN];
int logHead = 0, logCount = 0;
SemaphoreHandle_t logMtx = nullptr;
static String lastResetNote;                                             // shown in the system log after a crash

static String logStamp() {                                              // wall-clock time once NTP is synced, uptime before that
  time_t now = time(nullptr);
  if (now > 1700000000L) { struct tm t; localtime_r(&now, &t); char b[12]; strftime(b, sizeof(b), "%H:%M:%S", &t); return String(b); }
  return String(millis() / 1000) + "s";
}
static void sPrint(const char* t) {                    // Serial output goes to the USB port AND to UART0 (the port the boot ROM prints on)
  Serial.print(t);
#if ARDUINO_USB_CDC_ON_BOOT
  Serial0.print(t);
#endif
}
static void sPrint(const String& t) { sPrint(t.c_str()); }
static void sPrintln(const char* t) { sPrint(t); sPrint("\n"); }
static void sPrintln(const String& t) { sPrintln(t.c_str()); }
static void sPrintf(const char* fmt, ...) {
  char b[400];
  va_list a; va_start(a, fmt); vsnprintf(b, sizeof(b), fmt, a); va_end(a);
  sPrint(b);
}
static int sRead() {                                     // a typed character from either port, or -1
  if (Serial.available()) return Serial.read();
#if ARDUINO_USB_CDC_ON_BOOT
  if (Serial0.available()) return Serial0.read();
#endif
  return -1;
}

static void logMsg(const String& m) {
  sPrintln(m);
  if (!logMtx) return;
  xSemaphoreTake(logMtx, portMAX_DELAY);
  logRing[logHead] = logStamp() + "  " + m;
  logHead = (logHead + 1) % LOGN;
  if (logCount < LOGN) logCount++;
  xSemaphoreGive(logMtx);
}

// ------------------------------------------------------------------ devices: DHCP names, MAC filter, VPN state
// The lwIP DHCP server does not keep host names, so the AP hooks below read the DHCP packets that pass by:
// a client's DISCOVER/REQUEST carries its host name (option 12), the server's ACK carries the IP it assigned.
#define LEASE_N 32                                                // 16 clients + history
struct Lease { uint8_t mac[6]; uint32_t ip; char name[32]; uint8_t dt; };   // dt: 0 unknown, 1 Android, 2 Windows, 3 Linux/embedded
static Lease leases[LEASE_N];
static portMUX_TYPE leaseMux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool leaseDirty = false;
static uint8_t leaseRr = 0;

static bool macIsZero(const uint8_t* m) { return !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5]); }
static void leaseSet(const uint8_t* mac, uint32_t ip, const char* name) {
  portENTER_CRITICAL(&leaseMux);
  int fr = -1, idx = -1;
  for (int i = 0; i < LEASE_N; i++) {
    if (macIsZero(leases[i].mac)) { if (fr < 0) fr = i; }
    else if (!memcmp(leases[i].mac, mac, 6)) { idx = i; break; }
  }
  if (idx < 0) {
    idx = fr >= 0 ? fr : (int)(leaseRr++ % LEASE_N);                      // table full: recycle round-robin
    memset(&leases[idx], 0, sizeof(Lease));
    memcpy(leases[idx].mac, mac, 6);
  }
  if (ip) leases[idx].ip = ip;
  if (name) strlcpy(leases[idx].name, name, sizeof(leases[idx].name));
  leaseDirty = true;
  portEXIT_CRITICAL(&leaseMux);
}
static bool leaseLookup(const uint8_t* mac, uint32_t* ip, char* name) {   // name must hold 32 bytes
  bool f = false;
  portENTER_CRITICAL(&leaseMux);
  for (int i = 0; i < LEASE_N; i++) if (!macIsZero(leases[i].mac) && !memcmp(leases[i].mac, mac, 6)) {
    *ip = leases[i].ip; strlcpy(name, leases[i].name, 32); f = true; break;
  }
  portEXIT_CRITICAL(&leaseMux);
  if (!f) { *ip = 0; name[0] = 0; }
  return f;
}
static void leaseSetType(const uint8_t* mac, uint8_t dt) {
  portENTER_CRITICAL(&leaseMux);
  for (int i = 0; i < LEASE_N; i++) if (!macIsZero(leases[i].mac) && !memcmp(leases[i].mac, mac, 6)) { if (leases[i].dt != dt) { leases[i].dt = dt; leaseDirty = true; } break; }
  portEXIT_CRITICAL(&leaseMux);
}
static uint8_t leaseTypeOf(const uint8_t* mac) {
  uint8_t t = 0;
  portENTER_CRITICAL(&leaseMux);
  for (int i = 0; i < LEASE_N; i++) if (!macIsZero(leases[i].mac) && !memcmp(leases[i].mac, mac, 6)) { t = leases[i].dt; break; }
  portEXIT_CRITICAL(&leaseMux);
  return t;
}
static bool isEspMac(const uint8_t* m) {                              // a few common Espressif address prefixes
  static const uint8_t esp[][3] = {{0x24,0x0A,0xC4},{0x30,0xAE,0xA4},{0x7C,0xDF,0xA1},{0xA4,0xCF,0x12},{0x84,0xF7,0x03},{0x3C,0x71,0xBF},{0x24,0x6F,0x28},
    {0xB4,0xE6,0x2D},{0xEC,0xFA,0xBC},{0x84,0xCC,0xA8},{0x8C,0xAA,0xB5},{0xCC,0x50,0xE3},{0x5C,0xCF,0x7F},{0x18,0xFE,0x34},{0x60,0x01,0x94},{0xDC,0x4F,0x22},{0x2C,0x3A,0xE8}};
  for (unsigned i = 0; i < sizeof(esp) / 3; i++) if (!memcmp(m, esp[i], 3)) return true;
  return false;
}
static uint8_t devType(const uint8_t* m) { uint8_t t = leaseTypeOf(m); return t ? t : (isEspMac(m) ? 4 : 0); }
static bool macOfIp(uint32_t ip, uint8_t* mac) {
  bool f = false;
  portENTER_CRITICAL(&leaseMux);
  for (int i = 0; i < LEASE_N; i++) if (ip && leases[i].ip == ip && !macIsZero(leases[i].mac)) { memcpy(mac, leases[i].mac, 6); f = true; break; }
  portEXIT_CRITICAL(&leaseMux);
  return f;
}
static void leasesSave() {
  Lease tmp[LEASE_N];
  portENTER_CRITICAL(&leaseMux); memcpy(tmp, leases, sizeof(tmp)); leaseDirty = false; portEXIT_CRITICAL(&leaseMux);
  prefs.putBytes("leases", tmp, sizeof(tmp));
}
static void leasesLoad() {
  if (prefs.getBytesLength("leases") == sizeof(leases)) prefs.getBytes("leases", leases, sizeof(leases));
}

static inline bool looksLikeDhcp(const struct pbuf* p, uint16_t sp, uint16_t dp) {   // cheap pre-check, no copying
  if (!p || p->len < 42 || p->tot_len < 282 || p->tot_len > 900) return false;
  const uint8_t* d = (const uint8_t*)p->payload;
  if (d[12] != 0x08 || d[13] != 0x00 || d[14] != 0x45 || d[23] != 17) return false;   // IPv4, no IP options, UDP
  return (((uint16_t)d[34] << 8) | d[35]) == sp && (((uint16_t)d[36] << 8) | d[37]) == dp;
}
static void dhcpSnoop(const uint8_t* f, int n) {                      // f = Ethernet frame
  if (n < 14 + 20 + 8 + 240) return;
  const uint8_t* b = f + 14 + 20 + 8;                                  // BOOTP header
  if (b[236] != 99 || b[237] != 130 || b[238] != 83 || b[239] != 99) return;     // magic cookie
  const uint8_t* mac = b + 28;
  uint8_t type = 0, dt = 0; char nm[32]; int nl = 0; nm[0] = 0;
  const uint8_t* o = b + 240; const uint8_t* end = f + n;
  while (o < end) {
    uint8_t code = *o++;
    if (code == 255) break;
    if (code == 0) continue;
    if (o >= end) break;
    uint8_t l = *o++;
    if (o + l > end) break;
    if (code == 53 && l == 1) type = o[0];
    else if (code == 60 && l >= 4) { if (!memcmp(o, "andr", 4)) dt = 1; else if (!memcmp(o, "MSFT", 4)) dt = 2; else if (!memcmp(o, "udhc", 4) || !memcmp(o, "dhcp", 4)) dt = 3; }
    else if (code == 12) for (int k = 0; k < l && nl < 31; k++) {
      char ch = (char)o[k];
      if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.') nm[nl++] = ch;
    }
    o += l;
  }
  nm[nl] = 0;
  bool fromClient = (((uint16_t)f[34] << 8) | f[35]) == 68;
  if (fromClient && (type == 1 || type == 3)) { leaseSet(mac, 0, nl ? nm : nullptr); if (dt) leaseSetType(mac, dt); }   // DISCOVER / REQUEST: remember the device, its host name and type
  if (!fromClient && type == 5) { uint32_t yi; memcpy(&yi, b + 16, 4); leaseSet(mac, yi, nullptr); }   // ACK: MAC -> IP
}

// ---- MAC filter ----
static uint8_t macList[32][6];
static volatile int macN = 0;
static bool macFromStr(const String& s, uint8_t* out) {              // "AA:BB:CC:DD:EE:FF", optionally followed by a name
  if (s.length() < 17 || (s.length() > 17 && s[17] != ' ' && s[17] != '\t')) return false;
  for (int i = 0; i < 6; i++) {
    char a = s[i * 3], b = s[i * 3 + 1];
    if (!isxdigit((unsigned char)a) || !isxdigit((unsigned char)b)) return false;
    if (i < 5 && s[i * 3 + 2] != ':' && s[i * 3 + 2] != '-') return false;
    out[i] = (uint8_t)strtoul(s.substring(i * 3, i * 3 + 2).c_str(), nullptr, 16);
  }
  return true;
}
static String macToStr(const uint8_t* m) {
  char b[18]; snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}
static void macListParse(const String& txt) {
  macN = 0;
  int n = 0, i = 0, L = txt.length();
  while (i < L && n < 32) {
    int j = txt.indexOf('\n', i);
    if (j < 0) j = L;
    String t = txt.substring(i, j);
    i = j + 1;
    t.trim();
    if (macFromStr(t, macList[n])) n++;
  }
  macN = n;
}
static bool macListed(const uint8_t* m) {
  for (int i = 0; i < macN; i++) if (!memcmp(macList[i], m, 6)) return true;
  return false;
}
// ---- device nicknames: your own name per MAC, shown everywhere ----
#define NICK_N 32
struct Nick { uint8_t mac[6]; char name[24]; };
static Nick nicks[NICK_N];
static int nickN = 0;
static const char* nickOf(const uint8_t* m) {
  for (int i = 0; i < nickN; i++) if (!memcmp(nicks[i].mac, m, 6)) return nicks[i].name;
  return nullptr;
}
static String nickClean(String t) {
  t.trim();
  String o;
  for (size_t i = 0; i < t.length() && o.length() < 23; i++) {
    char c = t[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '.' || c == '_' || c == '-') o += c;
  }
  o.trim();
  return o;
}
static String nickText() {
  String o;
  for (int i = 0; i < nickN; i++) { o += macToStr(nicks[i].mac); o += ' '; o += nicks[i].name; o += '\n'; }
  return o;
}
static void nickParse(const String& in) {
  nickN = 0;
  int i = 0, L = in.length();
  while (i < L && nickN < NICK_N) {
    int j = in.indexOf('\n', i);
    if (j < 0) j = L;
    String t = in.substring(i, j);
    i = j + 1;
    t.trim();
    uint8_t m[6];
    if (!macFromStr(t, m) || t.length() <= 17) continue;
    String nm = nickClean(t.substring(17));
    if (!nm.length()) continue;
    memcpy(nicks[nickN].mac, m, 6); strlcpy(nicks[nickN].name, nm.c_str(), sizeof(nicks[nickN].name)); nickN++;
  }
}
static bool nickSet(const uint8_t* m, String name) {                   // empty name removes the nickname
  name = nickClean(name);
  int k = -1;
  for (int i = 0; i < nickN; i++) if (!memcmp(nicks[i].mac, m, 6)) k = i;
  if (!name.length()) {
    if (k < 0) return true;
    for (int i = k; i < nickN - 1; i++) nicks[i] = nicks[i + 1];
    nickN--;
  } else if (k >= 0) strlcpy(nicks[k].name, name.c_str(), sizeof(nicks[k].name));
  else {
    if (nickN >= NICK_N) return false;
    memcpy(nicks[nickN].mac, m, 6); strlcpy(nicks[nickN].name, name.c_str(), sizeof(nicks[nickN].name)); nickN++;
  }
  cfg.nicks = nickText();
  prefs.putString("nicks", cfg.nicks);
  return true;
}

// ---- schedule blocking: a device is kept off the Wi-Fi inside its time window (the window may cross midnight) ----
#define SCH_N 16
struct Sch { uint8_t mac[6]; uint16_t from, to; };                     // minutes since midnight
static Sch schs[SCH_N];                                                // live rules
static Sch schW[SCH_N];                                                // staging area while parsing
static volatile int schN = 0;
static bool schTime(const String& t, uint16_t* out) {                  // "HH:MM"
  if (t.length() != 5 || t[2] != ':') return false;
  for (int i = 0; i < 5; i++) if (i != 2 && (t[i] < '0' || t[i] > '9')) return false;
  int h = (t[0] - '0') * 10 + (t[1] - '0'), m = (t[3] - '0') * 10 + (t[4] - '0');
  if (h > 23 || m > 59) return false;
  *out = h * 60 + m;
  return true;
}
static int schParse(const String& in, String* err) {                   // text -> schW, returns the number of rules or -1
  int n = 0, i = 0, L = in.length();
  while (i < L) {
    int j = in.indexOf('\n', i);
    if (j < 0) j = L;
    String t = in.substring(i, j);
    i = j + 1;
    t.trim();
    if (!t.length()) continue;
    uint8_t m[6];
    String r = t.length() > 17 ? t.substring(17) : String("");
    r.trim();
    if (!macFromStr(t, m) || r.length() != 11 || r[5] != '-') { if (err) *err = String("bad line: ") + t.substring(0, 40) + " (format: AA:BB:CC:DD:EE:FF 22:00-07:00)"; return -1; }
    uint16_t a, b;
    if (!schTime(r.substring(0, 5), &a) || !schTime(r.substring(6), &b) || a == b) { if (err) *err = String("bad time window: ") + r; return -1; }
    if (n >= SCH_N) { if (err) *err = String("at most ") + SCH_N + " rules"; return -1; }
    memcpy(schW[n].mac, m, 6); schW[n].from = a; schW[n].to = b; n++;
  }
  return n;
}
static String schText(int n) {                                         // schW -> normalised text
  String o;
  char b[16];
  for (int i = 0; i < n; i++) {
    snprintf(b, sizeof(b), "%02u:%02u-%02u:%02u", schW[i].from / 60, schW[i].from % 60, schW[i].to / 60, schW[i].to % 60);
    o += macToStr(schW[i].mac); o += ' '; o += b; o += '\n';
  }
  return o;
}
static void schCommit(int n) { for (int i = 0; i < n; i++) schs[i] = schW[i]; schN = n; }
static void schedLoad() { int n = schParse(cfg.sched, nullptr); schCommit(n < 0 ? 0 : n); }
static bool schBlockedBy(const uint8_t* m, bool staged, int n) {       // is this device inside a blocked window right now?
  const Sch* a = staged ? schW : schs;
  int cnt = staged ? n : (int)schN;
  if (!cnt) return false;
  time_t now = time(nullptr);
  if (now < 1700000000L) return false;                                 // no valid clock yet: never lock anybody out
  struct tm t; localtime_r(&now, &t);
  uint16_t cur = t.tm_hour * 60 + t.tm_min;
  for (int i = 0; i < cnt; i++) {
    if (memcmp(a[i].mac, m, 6)) continue;
    uint16_t f = a[i].from, e = a[i].to;
    if (f < e ? (cur >= f && cur < e) : (cur >= f || cur < e)) return true;
  }
  return false;
}
static bool schedBlocked(const uint8_t* m) { return schBlockedBy(m, false, 0); }

// ---- per-client traffic: bytes seen on the AP interface, by address 192.168.<apOct>.x ----
static inline void trCount(struct pbuf* p, bool up) {
  if (p->tot_len < 34) return;
  uint8_t tmp[34];
  const uint8_t* h;
  if (p->len >= 34) h = (const uint8_t*)p->payload;
  else { if (pbuf_copy_partial(p, tmp, 34, 0) != 34) return; h = tmp; }
  if (h[12] != 0x08 || h[13] != 0x00) return;                          // IPv4 only
  const uint8_t* a = h + (up ? 26 : 30);                               // source of an upload, destination of a download
  if (a[0] != 192 || a[1] != 168 || a[2] != cfg.apOct) return;
  if (up) trUl[a[3]] += p->tot_len; else trDl[a[3]] += p->tot_len;
}

static bool macAllowed(const uint8_t* m) {
  if (schedBlocked(m)) return false;
  if (cfg.macMode == 1) return !macListed(m);
  if (cfg.macMode == 2) return macListed(m);
  return true;
}

// ---- static DHCP: a fixed IP address per device ----
// The lwIP DHCP server has no per-device reservations, so the AP input hook answers DISCOVER/REQUEST packets of
// reserved devices itself (dhcpStaticHandle below) and the built-in server never sees them. Reserved addresses
// must lie in 192.168.<subnet>.50-254: the built-in server hands out the low addresses first (.2, .3, ...), so it
// cannot reach this range with at most 16 clients.
#define STATIC_MAX 32
#define STATIC_MIN_HOST 50
struct StEntry { uint8_t mac[6]; uint32_t ip; char lab[24]; };
static StEntry stLive[STATIC_MAX];                                    // read by the Wi-Fi task, guarded by leaseMux
static volatile int stN = 0;
static StEntry stWork[STATIC_MAX];                                    // scratch for the web handlers (web task only)

static uint32_t staticIpOf(const uint8_t* mac) {
  uint32_t r = 0;
  portENTER_CRITICAL(&leaseMux);
  for (int i = 0; i < stN; i++) if (!memcmp(stLive[i].mac, mac, 6)) { r = stLive[i].ip; break; }
  portEXIT_CRITICAL(&leaseMux);
  return r;
}
static bool staticIpOk(const IPAddress& ip) {
  return ip[0] == 192 && ip[1] == 168 && ip[2] == cfg.apOct && ip[3] >= STATIC_MIN_HOST && ip[3] <= 254;
}
static void staticLabel(const String& s, char* out) {                 // out holds 24 bytes
  int n = 0;
  for (size_t i = 0; i < s.length() && n < 23; i++) {
    char c = s[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') out[n++] = c;
    else if (c == ' ' && n) out[n++] = '-';
  }
  out[n] = 0;
}
// Parses "MAC IP name" lines into stWork. strict: stop with a message; lenient (boot): skip bad lines. Returns the count or -1.
static int staticParse(const String& in, bool strict, String* err) {
  int n = 0, ln = 0, i = 0, L = in.length();
  while (i < L) {
    int j = in.indexOf('\n', i);
    if (j < 0) j = L;
    String t = in.substring(i, j);
    i = j + 1;
    t.trim(); ln++;
    if (!t.length()) continue;
    StEntry e; memset(&e, 0, sizeof(e));
    bool ok = macFromStr(t, e.mac) && t.length() > 18;
    IPAddress ip; String lab; String why = "expected: MAC address, IP address, optional name";
    if (ok) {
      String r = t.substring(17); r.trim();
      int sp = r.indexOf(' '); int tb = r.indexOf('\t');
      if (sp < 0 || (tb >= 0 && tb < sp)) sp = tb;
      String is = sp < 0 ? r : r.substring(0, sp);
      lab = sp < 0 ? String("") : r.substring(sp + 1);
      ok = ip.fromString(is);
      if (ok && !staticIpOk(ip)) { ok = false; why = String("the IP must be 192.168.") + cfg.apOct + "." + STATIC_MIN_HOST + " to 192.168." + cfg.apOct + ".254"; }
    }
    if (ok) for (int k = 0; k < n; k++) {
      if (!memcmp(stWork[k].mac, e.mac, 6)) { ok = false; why = "this MAC address is listed twice"; break; }
      if (stWork[k].ip == (uint32_t)ip) { ok = false; why = "this IP address is used twice"; break; }
    }
    if (ok && n >= STATIC_MAX) { ok = false; why = String("at most ") + STATIC_MAX + " devices"; }
    if (!ok) {
      if (strict) { if (err) *err = String("Line ") + ln + ": " + why; return -1; }
      continue;
    }
    e.ip = (uint32_t)ip; staticLabel(lab, e.lab);
    stWork[n++] = e;
  }
  return n;
}
static String staticText(int n) {                                     // stWork -> normalised settings text
  String o;
  for (int i = 0; i < n; i++) {
    char b[18]; const uint8_t* m = stWork[i].mac;
    snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    o += b; o += ' '; o += IPAddress(stWork[i].ip).toString();
    if (stWork[i].lab[0]) { o += ' '; o += stWork[i].lab; }
    o += '\n';
  }
  return o;
}
static void staticCommit(int n) {                                     // stWork -> live table
  portENTER_CRITICAL(&leaseMux);
  memcpy(stLive, stWork, sizeof(StEntry) * n);
  stN = n;
  portEXIT_CRITICAL(&leaseMux);
}
static void staticLoad() { int n = staticParse(cfg.statics, false, nullptr); if (n < 0) n = 0; staticCommit(n); }

// ---- WireGuard VPN state (the tunnel itself is started by vpnTick() in the housekeeping loop) ----
static volatile bool vpnPending = false, vpnUp = false;
static String vpnStatus;
static bool vpnWanted() {
#if ENABLE_WIREGUARD
  return cfg.vpn && cfg.vpnKey.length() == 44 && cfg.vpnPeerKey.length() == 44 && cfg.vpnEndpoint.length() > 0;
#else
  return false;
#endif
}
static String vpnStatusText() {
#if ENABLE_WIREGUARD
  if (!cfg.vpn) return "off";
  if (!vpnWanted()) return "enabled, but the settings are incomplete";
  return vpnStatus.length() ? vpnStatus : String("waiting for the upstream");
#else
  return "not compiled in";
#endif
}
#if ENABLE_WIREGUARD
static WireGuard wg;
#endif

// ------------------------------------------------------------------ traffic counters
// Hooks on the lwIP link output of both interfaces:
//   AP  output = data sent TO clients  (download)
//   STA output = data sent UPSTREAM    (upload)
static volatile uint32_t apTxBytes = 0, apTxPk = 0, staTxBytes = 0, staTxPk = 0;
static netif_linkoutput_fn apOrig = nullptr, staOrig = nullptr;

// ---- static DHCP: answer DISCOVER/REQUEST of reserved devices ourselves ----
struct DhcpReq { uint8_t mac[6]; uint8_t type; uint16_t flags; uint32_t xid; uint32_t ip; uint32_t reqIp; };
static struct netif* apNetif = nullptr;
static uint32_t apIpU32() { uint8_t a[4] = {192, 168, cfg.apOct, 1}; uint32_t v; memcpy(&v, a, 4); return v; }

static void dhcpReplyCb(void* arg) {                                  // runs in the tcpip thread
  DhcpReq* r = (DhcpReq*)arg;
  struct netif* nif = apNetif;
  if (nif && apOrig) {
    uint8_t rt = (r->type == 1) ? 2 : ((r->reqIp == r->ip) ? 5 : 6);  // OFFER / ACK / NAK
    uint32_t me = apIpU32();
    uint32_t lease = (uint32_t)cfg.dhcpLeaseMin * 60;
    uint32_t dns1 = 0, dns2 = 0;
    esp_netif_t* ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
    if (ap) {
      esp_netif_dns_info_t d;
      if (esp_netif_get_dns_info(ap, ESP_NETIF_DNS_MAIN, &d) == ESP_OK) dns1 = d.ip.u_addr.ip4.addr;
      if (esp_netif_get_dns_info(ap, ESP_NETIF_DNS_BACKUP, &d) == ESP_OK) dns2 = d.ip.u_addr.ip4.addr;
    }
    if (!dns1) dns1 = me;
    uint8_t opt[80]; int o = 0;
    opt[o++] = 53; opt[o++] = 1; opt[o++] = rt;
    opt[o++] = 54; opt[o++] = 4; memcpy(opt + o, &me, 4); o += 4;
    if (rt != 6) {
      uint32_t t1 = lease / 2, t2 = lease / 8 * 7, mask = 0x00FFFFFFu;  // 255.255.255.0 in network byte order
      uint8_t bc[4] = {192, 168, cfg.apOct, 255};
      uint32_t v;
      v = __builtin_bswap32(lease); opt[o++] = 51; opt[o++] = 4; memcpy(opt + o, &v, 4); o += 4;
      v = __builtin_bswap32(t1);    opt[o++] = 58; opt[o++] = 4; memcpy(opt + o, &v, 4); o += 4;
      v = __builtin_bswap32(t2);    opt[o++] = 59; opt[o++] = 4; memcpy(opt + o, &v, 4); o += 4;
      opt[o++] = 1;  opt[o++] = 4; memcpy(opt + o, &mask, 4); o += 4;
      opt[o++] = 3;  opt[o++] = 4; memcpy(opt + o, &me, 4); o += 4;
      opt[o++] = 6;  opt[o++] = dns2 ? 8 : 4; memcpy(opt + o, &dns1, 4); o += 4;
      if (dns2) { memcpy(opt + o, &dns2, 4); o += 4; }
      opt[o++] = 28; opt[o++] = 4; memcpy(opt + o, bc, 4); o += 4;
    }
    opt[o++] = 255;
    int bootp = 240 + o; if (bootp < 300) bootp = 300;
    int total = 14 + 20 + 8 + bootp;
    struct pbuf* p = pbuf_alloc(PBUF_RAW, total, PBUF_RAM);
    if (p) {
      uint8_t* d = (uint8_t*)p->payload;
      memset(d, 0, total);
      memset(d, 0xFF, 6); memcpy(d + 6, nif->hwaddr, 6); d[12] = 0x08; d[13] = 0x00;
      uint8_t* ipH = d + 14;
      ipH[0] = 0x45; ipH[2] = (20 + 8 + bootp) >> 8; ipH[3] = (20 + 8 + bootp) & 255;
      ipH[8] = 64; ipH[9] = 17; memcpy(ipH + 12, &me, 4); memset(ipH + 16, 0xFF, 4);
      uint32_t sum = 0;
      for (int k = 0; k < 20; k += 2) sum += ((uint32_t)ipH[k] << 8) | ipH[k + 1];
      while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
      sum = ~sum & 0xFFFF; ipH[10] = sum >> 8; ipH[11] = sum & 255;
      uint8_t* u = d + 34;
      u[0] = 0; u[1] = 67; u[2] = 0; u[3] = 68; u[4] = (8 + bootp) >> 8; u[5] = (8 + bootp) & 255;   // UDP checksum 0 = none
      uint8_t* bp = d + 42;
      bp[0] = 2; bp[1] = 1; bp[2] = 6;
      memcpy(bp + 4, &r->xid, 4); bp[10] = r->flags >> 8; bp[11] = r->flags & 255;
      if (rt != 6) { memcpy(bp + 16, &r->ip, 4); memcpy(bp + 20, &me, 4); }
      memcpy(bp + 28, r->mac, 6);
      bp[236] = 99; bp[237] = 130; bp[238] = 83; bp[239] = 99;
      memcpy(bp + 240, opt, o);
      apOrig(nif, p);
      pbuf_free(p);
      if (rt == 5) {
        leaseSet(r->mac, r->ip, nullptr);
        logMsg(String("Static DHCP: ") + macToStr(r->mac) + " -> " + IPAddress(r->ip).toString());
      }
    }
  }
  free(r);
}
// f = Ethernet frame of a client DHCP packet. True = handled here (the caller drops the packet).
static bool dhcpStaticHandle(const uint8_t* f, int n) {
  if (!stN || n < 14 + 20 + 8 + 240) return false;
  const uint8_t* b = f + 42;
  if (b[0] != 1 || b[1] != 1 || b[2] != 6 || b[236] != 99 || b[237] != 130 || b[238] != 83 || b[239] != 99) return false;
  uint32_t ip = staticIpOf(b + 28);
  if (!ip) return false;
  uint8_t type = 0; uint32_t reqIp = 0, sid = 0;
  const uint8_t* o = b + 240; const uint8_t* end = f + n;
  while (o < end) {
    uint8_t code = *o++;
    if (code == 255) break;
    if (code == 0) continue;
    if (o >= end) break;
    uint8_t l = *o++;
    if (o + l > end) break;
    if (code == 53 && l == 1) type = o[0];
    else if (code == 50 && l == 4) memcpy(&reqIp, o, 4);
    else if (code == 54 && l == 4) memcpy(&sid, o, 4);
    o += l;
  }
  if (type != 1 && type != 3) return false;                           // INFORM / RELEASE / DECLINE: leave to the built-in server
  if (type == 3 && sid && sid != apIpU32()) return false;             // the client chose another server
  DhcpReq* r = (DhcpReq*)malloc(sizeof(DhcpReq));
  if (!r) return false;
  memcpy(r->mac, b + 28, 6); r->type = type; r->ip = ip;
  memcpy(&r->xid, b + 4, 4); r->flags = ((uint16_t)b[10] << 8) | b[11];
  uint32_t ci; memcpy(&ci, b + 12, 4);
  r->reqIp = reqIp ? reqIp : ci;                                       // renewing clients put their address in ciaddr
  if (tcpip_callback(dhcpReplyCb, r) != ERR_OK) { free(r); return false; }
  return true;
}

// Packets waiting to be sent use up the internal RAM when a fast sender meets a slow link. Keep a reserve for everything else:
// below it the newest packet is dropped, which TCP answers by slowing down. (WiFi buffers cannot live in PSRAM.)
static const size_t RAM_RESERVE = 14 * 1024;
static volatile uint32_t ramLow = 0xFFFFFFFF, ramDrops = 0;
static inline bool ramShort() {
  const uint32_t f = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (f < ramLow) ramLow = f;
  if (f >= RAM_RESERVE) return false;
  ramDrops = ramDrops + 1;
  return true;
}

static IRAM_ATTR err_t apHook(struct netif* n, struct pbuf* p) {
  if (p->tot_len > 400 && ramShort()) return ERR_MEM;
  trCount(p, false);
  apTxBytes = apTxBytes + p->tot_len; apTxPk = apTxPk + 1;
  if (looksLikeDhcp(p, 67, 68)) {                                      // server -> client: remember MAC -> IP
    static uint8_t snOut[512];
    int m = pbuf_copy_partial(p, snOut, sizeof(snOut), 0);
    dhcpSnoop(snOut, m);
  }
  return apOrig(n, p);
}
static netif_input_fn apInOrig = nullptr;
static IRAM_ATTR err_t apInHook(struct pbuf* p, struct netif* n) {              // client -> server: remember the host name
  apNetif = n;
  trCount(p, true);
  if (looksLikeDhcp(p, 68, 67)) {
    static uint8_t snIn[512];
    int m = pbuf_copy_partial(p, snIn, sizeof(snIn), 0);
    dhcpSnoop(snIn, m);
    if (stN && dhcpStaticHandle(snIn, m)) { pbuf_free(p); return ERR_OK; }   // reserved device: answered by dhcpReplyCb
  }
  return apInOrig(p, n);
}
static IRAM_ATTR err_t staHook(struct netif* n, struct pbuf* p) {
  if (p->tot_len > 400 && ramShort()) return ERR_MEM;
  staTxBytes = staTxBytes + p->tot_len; staTxPk = staTxPk + 1;
  return staOrig(n, p);
}

// ---- port forwarding through the lwIP NAPT port map (lwIP rewrites addresses and fixes all checksums) ----
// The two functions are looked up weakly: if this Arduino core was built without NAPT port maps the sketch
// still builds, and the dashboard says that forwarding is unavailable.
extern "C" uint8_t ip_portmap_add(uint8_t proto, uint32_t maddr, uint16_t mport, uint32_t daddr, uint16_t dport) __attribute__((weak));
extern "C" uint8_t ip_portmap_remove(uint8_t proto, uint16_t mport) __attribute__((weak));
struct FwdRule { uint16_t extPort; uint32_t intIp; uint16_t intPort; uint8_t proto; bool used; };
static FwdRule fwdRules[8], fwdApplied[8];
static int fwdN = 0, fwdAppliedN = 0;

static void fwdRulesParse(const String& s) {                           // "extPort:internalIP:internalPort:proto" per line, proto 6 = TCP, 17 = UDP
  fwdN = 0;
  int i = 0, L = s.length();
  while (i < L && fwdN < 8) {
    int j = s.indexOf('\n', i);
    if (j < 0) j = L;
    String line = s.substring(i, j);
    i = j + 1;
    line.trim();
    if (!line.length()) continue;
    int p1 = line.indexOf(':'), p2 = line.indexOf(':', p1 + 1), p3 = line.indexOf(':', p2 + 1);
    if (p1 < 0 || p2 < 0 || p3 < 0) continue;
    long ext = line.substring(0, p1).toInt(), intp = line.substring(p2 + 1, p3).toInt(), proto = line.substring(p3 + 1).toInt();
    IPAddress ip;
    if (!ip.fromString(line.substring(p1 + 1, p2))) continue;
    if (ext < 1 || ext > 65535 || intp < 1 || intp > 65535 || (proto != 6 && proto != 17)) continue;
    if (!(ip[0] == 192 && ip[1] == 168 && ip[2] == cfg.apOct && ip[3] >= 2 && ip[3] <= 254)) continue;   // only devices on this router's Wi-Fi
    fwdRules[fwdN].extPort = (uint16_t)ext; fwdRules[fwdN].intIp = (uint32_t)ip;
    fwdRules[fwdN].intPort = (uint16_t)intp; fwdRules[fwdN].proto = (uint8_t)proto; fwdRules[fwdN].used = true;
    fwdN++;
  }
}
static String fwdRulesToString() {
  String s;
  for (int i = 0; i < fwdN; i++) {
    if (i) s += '\n';
    s += String(fwdRules[i].extPort) + ":" + IPAddress(fwdRules[i].intIp).toString() + ":" + String(fwdRules[i].intPort) + ":" + String(fwdRules[i].proto);
  }
  return s;
}
static void fwdApply() {                                               // (re)installs the rules for the current upstream IP
  if (!ip_portmap_add) { if (fwdN) logMsg("Port forwarding unavailable: this Arduino core has no NAPT port maps"); return; }
  if (vpnWanted()) { if (fwdN) logMsg("Port forwarding is not used while the VPN is on"); return; }
  uint32_t my = (uint32_t)WiFi.localIP();
  if (!my) return;                                                     // upstream not connected yet: applied again when it is
  if (ip_portmap_remove) for (int i = 0; i < fwdAppliedN; i++) ip_portmap_remove(fwdApplied[i].proto, fwdApplied[i].extPort);
  fwdAppliedN = 0;
  for (int i = 0; i < fwdN; i++) {
    ip_portmap_add(fwdRules[i].proto, my, fwdRules[i].extPort, fwdRules[i].intIp, fwdRules[i].intPort);
    fwdApplied[fwdAppliedN++] = fwdRules[i];
  }
  logMsg(String("Port forwarding active: ") + fwdAppliedN + " rules");
}
static void installHooks() {
  esp_netif_t* ap  = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  struct netif* an = ap  ? (struct netif*)esp_netif_get_netif_impl(ap)  : nullptr;
  struct netif* sn = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
  if (an && !apOrig  && an->linkoutput) { apOrig  = an->linkoutput; an->linkoutput = apHook; }
  if (an && !apInOrig && an->input) { apInOrig = an->input; an->input = apInHook; }
  if (sn && !staOrig && sn->linkoutput) { staOrig = sn->linkoutput; sn->linkoutput = staHook; }
  logMsg(String("Traffic counters: AP ") + (apOrig ? "ok" : "FAILED") + ", STA " + (staOrig ? "ok" : "FAILED") + ", device names " + (apInOrig ? "ok" : "off"));
}

static const int HN = 60;                          // 60 one-second samples
// ---- per-core CPU load: 100% minus the time the idle task really ran (FreeRTOS run-time statistics, in microseconds) ----
static const int CPU_HN = 60;
static uint8_t cpu0Hist[CPU_HN] = {0}, cpu1Hist[CPU_HN] = {0};
static uint8_t cpuHead = 0, cpuCur0 = 0, cpuCur1 = 0;
static int cpuLoadOf(int core, uint32_t idleUs, uint32_t wallUs) {
  (void)core;
  if (!wallUs) return 0;
  int load = 100 - (int)((uint64_t)idleUs * 100 / wallUs);
  return load < 0 ? 0 : (load > 100 ? 100 : load);
}

static uint32_t hDl[HN], hUl[HN];
static uint8_t  hHead = 0;
static uint32_t curDl = 0, curUl = 0;
static uint64_t sessDown = 0, sessUp = 0, life0Down = 0, life0Up = 0;
static portMUX_TYPE histMux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t lastTotSave = 0;

static void saveTotals() {
  uint64_t d, u;
  portENTER_CRITICAL(&histMux); d = sessDown; u = sessUp; portEXIT_CRITICAL(&histMux);
  prefs.putULong64("totDn", life0Down + d);
  prefs.putULong64("totUp", life0Up + u);
  prefs.putULong("dnsQ", dnsQ0 + dnsQ);
  prefs.putULong("dnsB", dnsB0 + dnsBlocked);
}

// ------------------------------------------------------------------ helpers
static String randHex(size_t n) {
  String s; char b[3];
  for (size_t i = 0; i < n; i++) { snprintf(b, 3, "%02x", (uint8_t)(esp_random() & 0xff)); s += b; }
  return s;
}
static String randPw(size_t n) {
  const char* a = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  size_t L = strlen(a); String s;
  for (size_t i = 0; i < n; i++) s += a[esp_random() % L];
  return s;
}
static bool ctEq(const String& a, const String& b) {
  if (a.length() != b.length()) return false;
  uint8_t d = 0;
  for (size_t i = 0; i < a.length(); i++) d |= a[i] ^ b[i];
  return d == 0;
}
static String kdf(const String& salt, const String& pw) {
  uint8_t h[32] = {0};
  for (uint32_t i = 0; i < KDF_ITER; i++) {
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    mbedtls_sha256_update(&c, h, 32);
    mbedtls_sha256_update(&c, (const uint8_t*)salt.c_str(), salt.length());
    mbedtls_sha256_update(&c, (const uint8_t*)pw.c_str(), pw.length());
    mbedtls_sha256_finish(&c, h);
    mbedtls_sha256_free(&c);
  }
  String out; char b[3];
  for (int i = 0; i < 32; i++) { snprintf(b, 3, "%02x", h[i]); out += b; }
  return out;
}
static String esc(const String& s) {
  String o;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '&') o += "&amp;"; else if (c == '<') o += "&lt;";
    else if (c == '>') o += "&gt;"; else if (c == '"') o += "&quot;";
    else if (c == '\'') o += "&#39;"; else o += c;
  }
  return o;
}
static String jsonEsc(const String& s) {
  String o;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if ((uint8_t)c < 0x20) o += ' ';
    else o += c;
  }
  return o;
}
static IPAddress apIp() { return IPAddress(192, 168, cfg.apOct, 1); }

// ------------------------------------------------------------------ storage
static void saveCfg() {
  prefs.putString("staSsid", cfg.staSsid); prefs.putString("staPass", cfg.staPass);
  prefs.putBool("staPmf", cfg.staPmfReq);  prefs.putUChar("staMin", cfg.staMinSec);
  prefs.putString("dns1", cfg.dns1);       prefs.putString("dns2", cfg.dns2);
  prefs.putString("apSsid", cfg.apSsid);   prefs.putString("apPass", cfg.apPass);
  prefs.putUChar("apMode", cfg.apMode);    prefs.putBool("pmfReq", cfg.pmfReq);
  prefs.putUChar("apChan", cfg.apChannel); prefs.putString("country", cfg.country);
  prefs.putUChar("wifiProto", cfg.wifiProtocol);
  prefs.putBool("hidden", cfg.hidden);     prefs.putUChar("maxCli", cfg.maxCli);
  prefs.putUChar("apOct", cfg.apOct);      prefs.putChar("txPower", cfg.txPower);
  prefs.putUChar("ledBr", cfg.ledBright);
  prefs.putUShort("wdMin", cfg.wdMin);
  prefs.putUShort("dhcpL", cfg.dhcpLeaseMin);
  prefs.putString("tz", cfg.tz);
  { String fwdStr; for (int i = 0; i < fwdN; i++) { fwdStr += String(fwdRules[i].extPort) + ":" + IPAddress(fwdRules[i].intIp).toString() + ":" + String(fwdRules[i].intPort) + ":" + String(fwdRules[i].proto) + "\n"; } prefs.putString("fwd", fwdStr); }
  prefs.putBool("adb", cfg.adblock);       prefs.putString("allow", cfg.allow);
  prefs.putString("recs", cfg.records);
  prefs.putString("srcs", cfg.sources);    prefs.putString("srcSt", cfg.srcStat);
  prefs.putULong("srcTs", cfg.lastUpd);    prefs.putUChar("autoD", cfg.autoDays);
  prefs.putBool("vpn", cfg.vpn);           prefs.putString("vpnKey", cfg.vpnKey);
  prefs.putString("vpnPub", cfg.vpnPeerKey); prefs.putString("vpnEp", cfg.vpnEndpoint);
  prefs.putUShort("vpnPort", cfg.vpnPort); prefs.putString("vpnIp", cfg.vpnIp);
  prefs.putUChar("macMode", cfg.macMode);  prefs.putString("macs", cfg.macs);  prefs.putString("statics", cfg.statics);
  prefs.putBool("qlog", cfg.qlog);         prefs.putBool("mdns", cfg.mdns);
  prefs.putString("staSsid2", cfg.staSsid2); prefs.putString("staPass2", cfg.staPass2);
  prefs.putString("salt", cfg.salt);       prefs.putString("hash", cfg.hash);
}
static void loadCfg() {
  prefs.begin("router", false);
  if (!prefs.isKey("hash")) {              // first boot / after factory reset: captive-portal setup, no secrets are generated here
    setupMode = true;
    uint8_t m[6]; esp_read_mac(m, ESP_MAC_WIFI_SOFTAP);
    char id[8]; snprintf(id, sizeof(id), "%02X%02X", m[4], m[5]);
    cfg.apSsid = String("Gatekeeper-Setup-") + id;
    cfg.apPass = "";
    setupUntil = millis() + 600000UL;
    sPrint(String("\nFirst start: join the open Wi-Fi network \"") + cfg.apSsid + "\", press the BOOT button once and follow the page that opens.\n");
    logMsg("First start: setup portal open");
    return;
  }
  cfg.staSsid = prefs.getString("staSsid", ""); cfg.staPass = prefs.getString("staPass", "");
  cfg.staPmfReq = prefs.getBool("staPmf", false); cfg.staMinSec = prefs.getUChar("staMin", 0);
  cfg.dns1 = prefs.getString("dns1", prefs.getString("dnsPri", "1.1.1.1"));   // migrates old key
  cfg.dns2 = prefs.getString("dns2", "8.8.8.8");
  cfg.apSsid = prefs.getString("apSsid", "Gatekeeper-S3"); cfg.apPass = prefs.getString("apPass", "");
  cfg.apMode = prefs.getUChar("apMode", 0); cfg.pmfReq = prefs.getBool("pmfReq", true);
  cfg.apChannel = prefs.getUChar("apChan", 1); cfg.country = prefs.getString("country", "01");
  cfg.wifiProtocol = prefs.getUChar("wifiProto", 3);
  cfg.hidden = prefs.getBool("hidden", false); cfg.maxCli = prefs.getUChar("maxCli", 4);
  cfg.apOct = prefs.getUChar("apOct", 4); cfg.txPower = prefs.getChar("txPower", 78);
  cfg.ledBright = prefs.getUChar("ledBr", 2);
  cfg.wdMin = prefs.getUShort("wdMin", 0);
  cfg.dhcpLeaseMin = prefs.getUShort("dhcpL", 60);
  cfg.tz = prefs.getString("tz", "UTC0");
  cfg.adblock = prefs.getBool("adb", false); cfg.allow = prefs.getString("allow", "");
  cfg.records = prefs.getString("recs", "");
  cfg.sources = prefs.getString("srcs", cfg.sources); cfg.srcStat = prefs.getString("srcSt", "");
  cfg.lastUpd = prefs.getULong("srcTs", 0); cfg.autoDays = prefs.getUChar("autoD", 0);
  cfg.vpn = prefs.getBool("vpn", false); cfg.vpnKey = prefs.getString("vpnKey", "");
  cfg.vpnPeerKey = prefs.getString("vpnPub", ""); cfg.vpnEndpoint = prefs.getString("vpnEp", "");
  cfg.vpnPort = prefs.getUShort("vpnPort", 51820); cfg.vpnIp = prefs.getString("vpnIp", "10.0.0.2");
  cfg.macMode = prefs.getUChar("macMode", 0); cfg.macs = prefs.getString("macs", ""); cfg.statics = prefs.getString("statics", "");
  cfg.qlog = prefs.getBool("qlog", false); cfg.mdns = prefs.getBool("mdns", true);
  cfg.staSsid2 = prefs.getString("staSsid2", ""); cfg.staPass2 = prefs.getString("staPass2", "");
  cfg.nicks = prefs.getString("nicks", ""); cfg.sched = prefs.getString("sched", "");
  cfg.salt = prefs.getString("salt", ""); cfg.hash = prefs.getString("hash", "");
  life0Down = prefs.getULong64("totDn", 0); life0Up = prefs.getULong64("totUp", 0);
  dnsQ0 = prefs.getULong("dnsQ", 0); dnsB0 = prefs.getULong("dnsB", 0);
  if (cfg.apChannel < 1 || cfg.apChannel > 13) cfg.apChannel = 1;
}
static void factoryReset() {
  ledForce = true;
  logMsg("Factory reset triggered, rebooting...");
  prefs.clear();
  delay(400);
  ESP.restart();
}

// ------------------------------------------------------------------ Wi-Fi
static void applyPerformanceTunings() {
  WiFi.setTxPower((wifi_power_t)cfg.txPower);
  WiFi.setSleep(false);
  esp_wifi_set_ps(WIFI_PS_NONE);                       // never doze: lowest latency, highest throughput

  // Dropping 802.11b is the biggest airtime win: no 1 Mbit/s management frames, no b-protection overhead.
  uint8_t proto; wifi_bandwidth_t bw;
  switch (cfg.wifiProtocol) {
    case 0:  proto = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G;                     bw = WIFI_BW_HT20; break;
    case 1:  proto = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N; bw = WIFI_BW_HT20; break;
    case 2:  proto = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N; bw = WIFI_BW_HT40; break;
    case 3:  proto = WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N;                     bw = WIFI_BW_HT20; break;
    default: proto = WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N;                     bw = WIFI_BW_HT40; break;
  }
  esp_wifi_set_protocol(WIFI_IF_AP, proto);
  esp_wifi_set_protocol(WIFI_IF_STA, proto);
  esp_wifi_set_bandwidth(WIFI_IF_AP, bw);
  esp_wifi_set_bandwidth(WIFI_IF_STA, bw);
}

static void enableNatAndDns() {
  esp_netif_t* ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  if (!ap) return;

  esp_netif_dns_info_t d1, d2;
  d1.ip.type = ESP_IPADDR_TYPE_V4;
  d1.ip.u_addr.ip4.addr = esp_ip4addr_aton(cfg.dns1.c_str());
  if (d1.ip.u_addr.ip4.addr == 0) d1.ip.u_addr.ip4.addr = esp_ip4addr_aton("1.1.1.1");
  d2.ip.type = ESP_IPADDR_TYPE_V4;
  d2.ip.u_addr.ip4.addr = esp_ip4addr_aton(cfg.dns2.c_str());
  if (d2.ip.u_addr.ip4.addr == 0) d2.ip.u_addr.ip4.addr = esp_ip4addr_aton("8.8.8.8");

  if ((cfg.adblock || setupMode) && dnsRunning) {       // clients ask us; we filter and forward to dns1/dns2 (setup: every name leads to the portal)
    d1.ip.u_addr.ip4.addr = (uint32_t)apIp();
    d2.ip.u_addr.ip4.addr = d1.ip.u_addr.ip4.addr;     // no public backup, or devices would bypass the filter
  }
  esp_netif_dhcps_stop(ap);
  esp_netif_set_dns_info(ap, ESP_NETIF_DNS_MAIN, &d1);
  esp_netif_set_dns_info(ap, ESP_NETIF_DNS_BACKUP, &d2);
  uint8_t offer = 0x02;                                    // OFFER_DNS: hand our DNS to clients via DHCP
  esp_netif_dhcps_option(ap, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER, &offer, sizeof(offer));
  uint32_t lease = cfg.dhcpLeaseMin;                     // minutes: settings changes reach clients within the hour
  esp_netif_dhcps_option(ap, ESP_NETIF_OP_SET, ESP_NETIF_IP_ADDRESS_LEASE_TIME, &lease, sizeof(lease));
  esp_netif_dhcps_start(ap);

  esp_err_t e = esp_netif_napt_enable(ap);
  natDone = (e == ESP_OK);
  logMsg(String("Memory: ") + ESP.getFreeHeap() / 1024 + " KB internal free, lowest " + ESP.getMinFreeHeap() / 1024 + " KB");
  logMsg(natDone ? "NAPT active" : String("NAPT activation FAILED (err ") + e + ")");
}

static struct netif* vpnNif = nullptr;
static void vpnKeepRoute() {                                            // a Wi-Fi reconnect makes the upstream the default route again: put the tunnel back
  if (!vpnUp || !vpnNif || netif_default == vpnNif) return;
  LOCK_TCPIP_CORE();
  netif_set_default(vpnNif);
  UNLOCK_TCPIP_CORE();
}

static void onWiFiEvent(arduino_event_id_t ev, arduino_event_info_t info) {
  switch (ev) {
    case ARDUINO_EVENT_WIFI_STA_GOT_IP:
      staUp = true; reconnDelay = 3000; staFails = 0;
      vpnKeepRoute();
      logMsg("Upstream connected, IP " + WiFi.localIP().toString());
      if (!natDone && !vpnPending) {                           // once per boot: restarting DHCP would drop client leases
        if (vpnWanted()) { vpnPending = true; logMsg("VPN: clients get internet only after the tunnel is up (kill switch)"); }
        else enableNatAndDns();
      }
      if (natDone) fwdApply();                                 // the upstream IP may have changed
      configTzTime(cfg.tz.c_str(), "pool.ntp.org", "time.google.com");   // real time for the log
      break;
    case ARDUINO_EVENT_WIFI_STA_DISCONNECTED:
      staUp = false;
      logMsg(String("Upstream lost (reason ") + info.wifi_sta_disconnected.reason + "), retry in " + (reconnDelay / 1000) + "s");
      if (cfg.staSsid2.length() && ++staFails >= 3) {                  // three failures in a row: try the other network
        staFails = 0; staAlt = !staAlt; staSwitch = true;
        logMsg(String("Failover: switching upstream to ") + (staAlt ? cfg.staSsid2 : cfg.staSsid));
      }
      if (cfg.staSsid.length()) { reconnectAt = millis() + reconnDelay; reconnDelay = min<uint32_t>(reconnDelay * 2, 60000); }
      if (staSwitch) reconnectAt = millis() + 1500;
      break;
    case ARDUINO_EVENT_WIFI_AP_STACONNECTED: {
      char m[18]; const uint8_t* a = info.wifi_ap_staconnected.mac;
      snprintf(m, sizeof(m), "%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
      if (!macAllowed(a)) { esp_wifi_deauth_sta(info.wifi_ap_staconnected.aid); logMsg(String("Device not allowed, kicked: ") + m); }
      else {
        uint32_t li; char ln[32];
        if (!leaseLookup(a, &li, ln) && !nickOf(a)) { logMsg(String("NEW DEVICE joined: ") + m); ledFlashUntil = millis() + 3000; }
        else logMsg(String("Client joined ") + m);
      }
      break; }
    case ARDUINO_EVENT_WIFI_AP_STADISCONNECTED: {
      char m[18]; const uint8_t* a = info.wifi_ap_stadisconnected.mac;
      snprintf(m, sizeof(m), "%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
      logMsg(String("Client left ") + m);
      break; }
    default: break;
  }
}

static void startAp() {
  IPAddress ip = apIp();
  WiFi.softAPConfig(ip, ip, IPAddress(255, 255, 255, 0));
  if (setupMode) {                                       // open network for the first-start portal only
    WiFi.softAP(cfg.apSsid.c_str(), (const char*)NULL, cfg.apChannel, false, 3);
    wifi_config_t sc;
    esp_wifi_get_config(WIFI_IF_AP, &sc);
    sc.ap.authmode = WIFI_AUTH_OPEN;
    sc.ap.max_connection = 3;
    esp_wifi_set_config(WIFI_IF_AP, &sc);
    logMsg("Setup AP started: " + cfg.apSsid + " (open, ch " + cfg.apChannel + ")");
    return;
  }
  const uint8_t mx = cfg.maxCli > ESP_WIFI_MAX_CONN_NUM ? ESP_WIFI_MAX_CONN_NUM : cfg.maxCli;
  WiFi.softAP(cfg.apSsid.c_str(), cfg.apPass.c_str(), cfg.apChannel, cfg.hidden, mx);

  wifi_config_t c;
  esp_wifi_get_config(WIFI_IF_AP, &c);
  c.ap.max_connection = mx;
  c.ap.beacon_interval = 100;
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 1, 0)
  c.ap.dtim_period = 1;
#endif
  c.ap.authmode = (cfg.apMode == 0) ? WIFI_AUTH_WPA3_PSK : WIFI_AUTH_WPA2_WPA3_PSK;
  c.ap.pmf_cfg.capable  = true;
  c.ap.pmf_cfg.required = (cfg.apMode == 0) ? true : cfg.pmfReq;   // WPA3-only always needs PMF
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 2, 0)
  c.ap.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
#endif
  esp_wifi_set_config(WIFI_IF_AP, &c);
  if (cfg.maxCli > mx) logMsg(String("Max clients ") + cfg.maxCli + " requested; the Wi-Fi hardware allows " + mx);
  logMsg("AP started: " + cfg.apSsid + " (" + (cfg.apMode == 0 ? "WPA3" : "WPA2/WPA3") + ", ch " + cfg.apChannel + ")");
}

static void startSta() {
  if (!cfg.staSsid.length()) { logMsg("No upstream configured (AP only)"); return; }
  wifi_config_t c = {};
  const bool alt = staAlt && cfg.staSsid2.length();
  const String& sS = alt ? cfg.staSsid2 : cfg.staSsid;
  const String& sP = alt ? cfg.staPass2 : cfg.staPass;
  strlcpy((char*)c.sta.ssid, sS.c_str(), sizeof(c.sta.ssid));
  strlcpy((char*)c.sta.password, sP.c_str(), sizeof(c.sta.password));
  c.sta.threshold.authmode = (cfg.staMinSec == 2) ? WIFI_AUTH_WPA3_PSK
                           : (cfg.staMinSec == 1) ? WIFI_AUTH_WPA2_WPA3_PSK : WIFI_AUTH_WPA2_PSK;
  c.sta.pmf_cfg.capable  = true;
  c.sta.pmf_cfg.required = cfg.staPmfReq || cfg.staMinSec == 2;
  c.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
  c.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 2, 0)
  c.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
#endif
  esp_wifi_set_config(WIFI_IF_STA, &c);
  esp_wifi_connect();
  logMsg("Connecting to upstream: " + sS + (alt ? " (backup network)" : ""));
}

// ------------------------------------------------------------------ LED + sampler task (core 1, keeps core 0 free for Wi-Fi/lwIP)
static void ledTask(void*) {
  uint32_t lastA = apTxPk, lastS = staTxPk, lastAB = apTxBytes, lastSB = staTxBytes, tick = 0;
  float dl = 0, ul = 0;
  uint32_t lastCol = 0xFFFFFFFF; uint8_t lastBr = 255;
  static const uint8_t lv[4] = {0, 15, 50, 130};
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(50));
    tick++;

    // traffic activity (packets in the last 50 ms)
    uint32_t a = apTxPk, s = staTxPk;
    dl = fmaxf(dl * 0.7f, fminf(1.0f, (a - lastA) / 6.0f));
    ul = fmaxf(ul * 0.7f, fminf(1.0f, (s - lastS) / 6.0f));
    lastA = a; lastS = s;

    float r = 0, g = 0, b = 0;
    bool blink = (tick / 10) % 2;                       // 500 ms
    if (ledForce)                    { r = 255; }
    else if ((int32_t)(ledFlashUntil - millis()) > 0) { if ((tick / 3) % 2) { r = 255; g = 140; } }   // new device joined
    else if (setupMode)              { if (setupClosed) { if ((tick / 20) % 4 == 0) b = 40; }          // window over: short blue flash
                                       else if ((int32_t)(setupOkUntil - millis()) > 0 && setupOkUntil) g = 120;   // unlocked: green
                                       else if ((tick / 4) % 2) { r = 110; b = 110; } }                   // waiting for BOOT: fast purple blink
    else if (otaBusy)                { r = 80; b = 80; }
    else if (!cfg.staSsid.length())  { b = 50; }                    // AP only
    else if (!staUp)                 { if (blink) { r = 90; g = 45; } }
    else if (!natDone)               { g = 40; b = 40; }
    else                             { g = 50; }
    r += ul * 195;                   g += ul * 70 + dl * 80;        b += dl * 195;

    uint8_t br = lv[cfg.ledBright & 3];
    uint32_t col = rgb.Color(min(255, (int)r), min(255, (int)g), min(255, (int)b));
    if (col != lastCol || br != lastBr) {               // only touch the LED when something changed
      rgb.setBrightness(br);
      rgb.setPixelColor(0, col);
      rgb.show();
      lastCol = col; lastBr = br;
    }

    if (tick % 20 == 0) {                               // once per second: byte rates + history
      uint32_t ab = apTxBytes, sb = staTxBytes;
      uint32_t dd = ab - lastAB, du = sb - lastSB;
      lastAB = ab; lastSB = sb;
      static uint32_t lastIdle[2] = {0, 0}, lastWall = 0;
      uint32_t wall = (uint32_t)esp_timer_get_time(), dw = wall - lastWall;
      int ld[2];
      for (int c = 0; c < 2; c++) {
        uint32_t id = (uint32_t)ulTaskGetIdleRunTimeCounterForCore(c);
        ld[c] = lastWall ? cpuLoadOf(c, id - lastIdle[c], dw) : 0;
        lastIdle[c] = id;
      }
      lastWall = wall;
      portENTER_CRITICAL(&histMux);
      hDl[hHead] = dd; hUl[hHead] = du; hHead = (hHead + 1) % HN;
      curDl = dd; curUl = du; sessDown += dd; sessUp += du;
      cpuCur0 = (uint8_t)ld[0]; cpu0Hist[cpuHead] = cpuCur0;
      cpuCur1 = (uint8_t)ld[1]; cpu1Hist[cpuHead] = cpuCur1;
      cpuHead = (uint8_t)((cpuHead + 1) % CPU_HN);
      //      cpu0Hist[cpuHead] = cpuCur0; cpu1Hist[cpuHead] = cpuCur1; cpuHead = (cpuHead + 1) % CPU_HN;
      portEXIT_CRITICAL(&histMux);
    }
  }
}

// ------------------------------------------------------------------ DNS ad blocker
// Blocklist storage: every domain is stored as 7-bit symbols (plain ASCII, so 8 characters take 7 bytes)
// followed by a 0 terminator symbol, bit-packed into one big blob in PSRAM. A sorted table of 32-bit bit
// offsets (the index) allows binary search. A listed domain also blocks all of its subdomains.
static const int HB = 6;                        // bytes per domain: a 48-bit hash
struct BlockList {                              // sorted table of 48-bit hashes (the same idea as the ESP32-C3 AdBlock)
  uint8_t*  tab = nullptr;                      // count hashes, big endian, sorted once the list is finished
  uint32_t  cap = 0, count = 0;                 // capacity / entries in use
  uint32_t  rawBytes = 0;                       // size the same domains would need as plain 8-bit text
  bool      inPsram = false, truncated = false;
  uint32_t  sorted = 0, parsed = 0;             // entries already merged in sorted order / valid domains seen while loading
  bool      flashLimited = false;               // the list was cut because the flash volume is full
} bl;

static SemaphoreHandle_t blMtx = nullptr;
static String blWhy;
static uint32_t blCapEst = 0;                                           // about how many domains the current update can hold
static volatile bool blSaving = false;                                  // the flash write runs in its own task
RTC_NOINIT_ATTR static uint32_t dbgMagic;                               // survives a reset: what was the blocklist code doing?
RTC_NOINIT_ATTR static uint32_t dbgPhase;
static inline void dbgSet(uint32_t p) { dbgMagic = 0xB10CB10CUL; dbgPhase = p; }                                                    // why the list is not in flash (shown on the dashboard)
static SemaphoreHandle_t resMtx = nullptr;
static uint32_t blFileBytes = 0;                                        // size of /bl.bin in flash (0: none)
static void blLoadFlash();
static void* blRealloc(void* p, size_t n);
static volatile bool blReady = false, blLoading = false, blSavePending = false, blFsOk = false, blSaved = false;
static uint32_t blLastChunk = 0;
static char recentBl[12][64];
static volatile uint8_t recentHead = 0;
static char allowArr[32][64];
static volatile int allowN = 0;

static void* blAlloc(size_t n) {
  return psramFound() ? heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) : heap_caps_malloc(n, MALLOC_CAP_8BIT);
}
// The table lives in one block that is reserved at boot and never given back: later the PSRAM is too fragmented for it.
static uint8_t* blPool = nullptr;
static size_t blPoolSize = 0;
static void blPoolInit() {
  if (blPool || !psramFound()) return;
  size_t big = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM), keep = 1280 * 1024;   // keep: DNS cache, query log, pages, uploads
  if (big < keep + 256 * 1024) return;
  size_t n = big - keep;
  if (n > 7168 * 1024) n = 7168 * 1024;
  blPool = (uint8_t*)blAlloc(n);
  if (blPool) { blPoolSize = n; logMsg(String("Blocklist memory reserved: ") + n / 1024 + " KB, room for " + (n - 8) / HB + " domains"); }
}
static uint8_t* tabAlloc(size_t n) { return blPool ? (n <= blPoolSize ? blPool : nullptr) : (uint8_t*)blAlloc(n); }
static void tabFree(uint8_t* t) { if (t && t != blPool) heap_caps_free(t); }
static void blFree() {
  tabFree(bl.tab);
  bl.tab = nullptr; bl.count = 0; bl.cap = 0; bl.rawBytes = 0; bl.truncated = false; bl.sorted = 0; bl.parsed = 0; bl.flashLimited = false;
}

// ---- hash table helpers ----
static inline uint64_t hash48(const char* s) {                          // FNV-1a, mixed, 48 bits
  uint64_t h = 1469598103934665603ULL;
  for (; *s; s++) { h ^= (uint8_t)*s; h *= 1099511628211ULL; }
  h ^= h >> 29; h *= 0xBF58476D1CE4E5B9ULL; h ^= h >> 32;
  return h >> 16;
}
static inline uint64_t tabGet(const uint8_t* t, uint32_t i) {
  const uint8_t* p = t + (size_t)i * HB;
  return ((uint64_t)p[0] << 40) | ((uint64_t)p[1] << 32) | ((uint64_t)p[2] << 24) | ((uint64_t)p[3] << 16) | ((uint64_t)p[4] << 8) | p[5];
}
static inline void tabPut(uint8_t* t, uint32_t i, uint64_t v) {
  uint8_t* p = t + (size_t)i * HB;
  p[0] = v >> 40; p[1] = v >> 32; p[2] = v >> 24; p[3] = v >> 16; p[4] = v >> 8; p[5] = (uint8_t)v;
}
static bool tabFind(const uint8_t* t, uint32_t n, uint64_t h) {         // binary search in the first n (sorted) entries
  int64_t lo = 0, hi = (int64_t)n - 1;
  while (lo <= hi) {
    int64_t mid = (lo + hi) >> 1;
    uint64_t v = tabGet(t, (uint32_t)mid);
    if (v == h) return true;
    if (v < h) lo = mid + 1; else hi = mid - 1;
  }
  return false;
}
static int cmp64(const void* a, const void* b) {
  uint64_t x = *(const uint64_t*)a, y = *(const uint64_t*)b;
  return x < y ? -1 : (x > y ? 1 : 0);
}
// In-place sort: the top 12 bits pick one of 4096 buckets (the hashes are uniformly spread), the buckets are
// distributed in place (American flag sort) and every small bucket is then sorted on its own. Duplicates are dropped.
static bool tabSortUnique(uint8_t* t, uint32_t& n) {
  if (n < 2) return true;
  uint32_t* st = (uint32_t*)blAlloc(2 * 4097 * sizeof(uint32_t));
  if (!st) return false;
  uint32_t* nx = st + 4097;
  memset(st, 0, 4097 * sizeof(uint32_t));
  for (uint32_t i = 0; i < n; i++) st[(tabGet(t, i) >> 36) + 1]++;
  for (int b = 0; b < 4096; b++) st[b + 1] += st[b];
  memcpy(nx, st, 4096 * sizeof(uint32_t));
  uint32_t ops = 0, mx = 0;
  for (uint32_t b = 0; b < 4096; b++) {
    uint32_t e = st[b + 1];
    if (e - st[b] > mx) mx = e - st[b];
    while (nx[b] < e) {
      uint64_t v = tabGet(t, nx[b]);
      uint32_t bb = (uint32_t)(v >> 36);
      if (bb == b) nx[b]++;
      else { uint32_t j = nx[bb]++; uint64_t w = tabGet(t, j); tabPut(t, j, v); tabPut(t, nx[b], w); }
      if ((++ops & 0x3FFFF) == 0) vTaskDelay(1);
    }
  }
  uint64_t* loc = (uint64_t*)heap_caps_malloc((size_t)mx * 8 + 8, MALLOC_CAP_8BIT);
  if (!loc) { heap_caps_free(st); return false; }
  for (uint32_t b = 0; b < 4096; b++) {
    uint32_t k = st[b + 1] - st[b], base = st[b];
    if (k > 1) {
      for (uint32_t i = 0; i < k; i++) loc[i] = tabGet(t, base + i);
      qsort(loc, k, 8, cmp64);
      for (uint32_t i = 0; i < k; i++) tabPut(t, base + i, loc[i]);
    }
    if ((b & 63) == 63) vTaskDelay(1);
  }
  heap_caps_free(loc); heap_caps_free(st);
  uint32_t w = 0; uint64_t last = ~0ULL;
  for (uint32_t i = 0; i < n; i++) {
    uint64_t v = tabGet(t, i);
    if (v != last) { tabPut(t, w++, v); last = v; }
    if ((i & 0x3FFFF) == 0x3FFFF) vTaskDelay(1);
  }
  n = w;
  return true;
}

static String memNote() { return String("heap ") + ESP.getFreeHeap() / 1024 + " KB, PSRAM " + ESP.getFreePsram() / 1024 + " KB free"; }
static void blCommitRun() {                                             // sort + de-duplicate everything loaded so far
  if (bl.count == bl.sorted) return;
  dbgSet(2);
  uint32_t n = bl.count;
  if (!bl.tab || !tabSortUnique(bl.tab, n)) {
    bl.count = 0; bl.sorted = 0; bl.truncated = true;
    blWhy = "not enough memory to sort the list";
    logMsg(String("Blocklist: not enough memory to sort the list (") + memNote() + ")");
    dbgSet(0);
    return;
  }
  bl.count = n; bl.sorted = n;
  dbgSet(0);
}

static bool blBegin() {
  if (!blLoading) xSemaphoreTake(blMtx, portMAX_DELAY);       // stays held until blFinish(): DNS then just forwards
  bl.inPsram = psramFound();
  size_t budget;
  if (blPool) budget = blPoolSize - 8;
  else {                                                               // no reserved block: take what is available in one piece
    const size_t oldRes = (blReady && bl.tab) ? (size_t)bl.count * HB : 0;
    size_t big = heap_caps_get_largest_free_block(bl.inPsram ? MALLOC_CAP_SPIRAM : (MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    if (oldRes > big) big = oldRes;
    budget = bl.inPsram ? (big > 1536 * 1024 ? big - 1024 * 1024 : 0) : big / 4;
  }
  if (budget < 32 * 1024) {
    blWhy = "not enough free memory to load a list (it needs a board with 8 MB PSRAM)";
    logMsg(String("Blocklist update refused: ") + memNote());
    blLoading = false; xSemaphoreGive(blMtx);
    return false;
  }
  size_t cap = budget / HB;
  bool flashLimited = false;
  if (blFsOk) {                                                        // the finished list is saved to flash: it has to fit in there
    size_t total = LittleFS.totalBytes(), used = LittleFS.usedBytes();
    size_t freeForList = total - (used > blFileBytes ? used - blFileBytes : 0);   // the old copy is replaced by the new one
    size_t room = freeForList > 65536 ? freeForList - 65536 : 0;
    logMsg(String("Blocklist update: the flash volume has room for about ") + room / 1024 + " KB (" + room / HB + " domains)");
    if (room / HB < cap) { cap = room / HB; flashLimited = true; }
    if (cap < 2048) {
      blWhy = "the flash volume is full; clear the list or give the volume more space";
      blLoading = false; xSemaphoreGive(blMtx);
      return false;
    }
  }
  blReady = false; blSaved = false;                            // from here on the running list is replaced
  blFree();
  bl.tab = tabAlloc(cap * HB + 8);
  if (!bl.tab) {
    blWhy = "no free block of memory for the list, restart the router";
    logMsg(String("Blocklist update refused, no block of ") + cap * HB / 1024 + " KB: " + memNote());
    blFree(); blLoading = false; xSemaphoreGive(blMtx); blLoadFlash(); return false; }
  bl.cap = (uint32_t)cap; bl.flashLimited = flashLimited;
  blCapEst = bl.cap;
  blLoading = true; blLastChunk = millis();
  logMsg(String("Blocklist update started: room for about ") + blCapEst + " domains, " + (cap * HB) / 1024 + " KB (" + memNote() + ")");
  return true;
}

static void blAddDomain(const char* d, size_t n) {
  bl.parsed++;
  uint64_t h = hash48(d);
  if (bl.sorted && tabFind(bl.tab, bl.sorted, h)) return;              // already present from an earlier list
  if (bl.count >= bl.cap) { bl.truncated = true; return; }
  tabPut(bl.tab, bl.count++, h);
  bl.rawBytes += (uint32_t)n + 1;
}

static bool isIpToken(const char* t) {
  if (strchr(t, ':')) return true;                    // IPv6
  for (const char* p = t; *p; p++) if (!((*p >= '0' && *p <= '9') || *p == '.')) return false;
  return *t != 0;                                      // IPv4
}
static bool normDomain(char* d, size_t& n) {          // lowercase + validate, in place
  char* s = d;
  if (n > 2 && s[0] == '*' && s[1] == '.') { s += 2; n -= 2; }
  while (n && s[n - 1] == '.') n--;
  if (n < 3 || n > 253) return false;
  bool dot = false, allNum = true;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (c >= 'A' && c <= 'Z') { c += 32; s[i] = c; }
    if ((c >= 'a' && c <= 'z') || c == '-' || c == '_') allNum = false;
    else if (c >= '0' && c <= '9') { }
    else if (c == '.') { if (i == 0 || s[i - 1] == '.') return false; dot = true; }
    else return false;
  }
  if (!dot || allNum) return false;
  if (s != d) memmove(d, s, n);
  d[n] = 0;
  return true;
}

static void blParseLine(const char* l, size_t n) {
  size_t a = 0, e = n;
  while (a < e && (l[a] == ' ' || l[a] == '\t' || l[a] == '\r')) a++;
  if (a >= e) return;
  char c0 = l[a];
  if (c0 == '#' || c0 == '!' || c0 == '[' || c0 == '@') return;     // comments, headers, exception rules
  for (size_t k = a; k < e; k++) if (l[k] == '#') { e = k; break; }  // inline comment
  char t1[260], t2[260]; size_t n1 = 0, n2 = 0, i = a;
  if (e - a >= 9 && (!strncmp(l + a, "address=/", 9) || !strncmp(l + a, "local=/", 7))) {         // dnsmasq: address=/domain/0.0.0.0
    while (i < e && l[i] != '/') i++;
    i++;
    while (i < e && n1 < 255 && l[i] != '/') t1[n1++] = l[i++];
  } else if (e - a >= 11 && !strncmp(l + a, "local-zone:", 11)) {                              // unbound: local-zone: "domain" always_null
    while (i < e && l[i] != '"') i++;
    i++;
    while (i < e && n1 < 255 && l[i] != '"') t1[n1++] = l[i++];
  } else if (i + 1 < e && l[i] == '|' && l[i + 1] == '|') {                 // Adblock syntax: ||example.com^
    i += 2;
    while (i < e && n1 < 255 && l[i] != '^' && l[i] != '/' && l[i] != '$' && l[i] != ' ' && l[i] != '\t' && l[i] != '\r') t1[n1++] = l[i++];
    if (i < e && l[i] != '^') return;                                // path or options: skip
  } else {                                                           // hosts file ("0.0.0.0 domain") or plain domain
    while (i < e && n1 < 255 && l[i] != ' ' && l[i] != '\t' && l[i] != '\r') t1[n1++] = l[i++];
    while (i < e && (l[i] == ' ' || l[i] == '\t')) i++;
    while (i < e && n2 < 255 && l[i] != ' ' && l[i] != '\t' && l[i] != '\r') t2[n2++] = l[i++];
  }
  t1[n1] = 0; t2[n2] = 0;
  char* d = t1; size_t dn = n1;
  if (n2 && isIpToken(t1)) { d = t2; dn = n2; }
  if (normDomain(d, dn)) blAddDomain(d, dn);
}
static void blParseChunk(const char* s, size_t len) {
  dbgSet(1);
  size_t i = 0;
  while (i < len) {
    size_t j = i;
    while (j < len && s[j] != '\n') j++;
    blParseLine(s + i, j - i);
    i = j + 1;
  }
  dbgSet(0);
}

static void blFinish() {
  if (!blLoading) return;
  logMsg(String("Blocklist finishing (") + memNote() + ")");
  blCommitRun();
  if (bl.tab && bl.count && bl.tab != blPool) {                        // give the unused part of the buffer back
    uint8_t* nt = (uint8_t*)blRealloc(bl.tab, (size_t)bl.count * HB + 8);
    if (nt) bl.tab = nt;
    bl.cap = bl.count;
  }
  blLoading = false;
  blReady = bl.count > 0 && bl.tab;
  xSemaphoreGive(blMtx);
  blSavePending = blFsOk && bl.count > 0;
  if (!blFsOk) blWhy = "no flash volume is mounted (check Tools > Flash Size, the partition scheme and the log)";
  logMsg(String("Blocklist ready: ") + bl.count + " domains" + (bl.truncated ? (bl.flashLimited ? " (flash volume full, list cut)" : " (memory full, list cut)") : ""));
}
static void blAbort() {                                                 // drop a half-finished update and bring back the last saved list
  if (!blLoading) return;
  blLoading = false; blReady = false; blSavePending = false;
  blFree();
  xSemaphoreGive(blMtx);
  blLoadFlash();                                                       // the saved copy in flash is still there
  logMsg(blReady ? "Blocklist update aborted, previous list restored" : "Blocklist update aborted, no saved list to restore");
}
static void blClear() {
  if (!blLoading) xSemaphoreTake(blMtx, portMAX_DELAY);
  blLoading = false; blReady = false; blSaved = false; blSavePending = false;
  blFree();
  xSemaphoreGive(blMtx);
  if (blFsOk) LittleFS.remove("/bl.bin");
  blFileBytes = 0;
  logMsg("Blocklist cleared");
}

// ---- storage: claim unallocated flash as a LittleFS volume; everything stored there is encrypted ----
static bool fsClaimed = false, keyOk = false, keyFresh = false;
static uint8_t encKey[32], macKey[32];
static mbedtls_aes_context flAes;                                       // keyed with encKey, used for random-access decryption of the flash list

static void cryptoInit() {
  uint8_t master[32], tmp[36];
  keyFresh = prefs.getBytes("blkey", master, 32) != 32;               // random device key, created on first use
  if (keyFresh) { esp_fill_random(master, 32); prefs.putBytes("blkey", master, 32); }
  memcpy(tmp, "enc!", 4); memcpy(tmp + 4, master, 32); mbedtls_sha256(tmp, 36, encKey, 0);
  memcpy(tmp, "mac!", 4); memcpy(tmp + 4, master, 32); mbedtls_sha256(tmp, 36, macKey, 0);
  memset(master, 0, sizeof(master)); memset(tmp, 0, sizeof(tmp));
  mbedtls_aes_init(&flAes); mbedtls_aes_setkey_enc(&flAes, encKey, 256);
  keyOk = true;
}
static bool ctEqB(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

static bool fsMount() {
  // Everything behind the last partition of the table is unallocated. Register it as an extra data
  // partition ("blstore") and let LittleFS take it over.
  uint32_t endMax = 0;
  esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, NULL);
  while (it) {
    const esp_partition_t* p = esp_partition_get(it);
    if (p->address + p->size > endMax) endMax = p->address + p->size;
    it = esp_partition_next(it);
  }
  uint32_t usable = 0, phys = 0;
  esp_flash_get_size(NULL, &usable);
  esp_flash_get_physical_size(NULL, &phys);
  if (phys && usable > phys) {                                         // built for a bigger chip than this one: never touch flash that does not exist
    logMsg(String("Flash chip is only ") + phys / 1048576 + " MB, the firmware was built for " + usable / 1048576 + " MB");
    usable = phys;
  }
  uint32_t start = (endMax + 0xFFF) & ~0xFFFu;
  if (phys > usable)
    logMsg(String("Flash chip is ") + phys / 1048576 + " MB but the firmware is built for " + usable / 1048576 +
           " MB: set Tools > Flash Size to " + phys / 1048576 + " MB to claim more space");
  if (usable > start && usable - start >= 256 * 1024) {
    uint32_t size = (usable - start) & ~0xFFFu;
    const esp_partition_t* part = nullptr;
    esp_err_t e = esp_partition_register_external(esp_flash_default_chip, start, size, "blstore",
                                                  ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_SPIFFS, &part);
    if (e == ESP_OK) {
      logMsg(String("Claimed unallocated flash: ") + size / 1024 + " KB at 0x" + String(start, HEX) + " (first start formats it)");
      if (LittleFS.begin(true, "/bl", 5, "blstore")) { fsClaimed = true; return true; }
      logMsg("Claimed flash could not be mounted, falling back");
    } else logMsg(String("Claiming unallocated flash failed (err ") + e + ")");
  } else logMsg("No unallocated flash behind the partition table");
  return LittleFS.begin(true);                                        // fallback: the scheme's own SPIFFS/LittleFS partition
}

// ---- AES-256-CTR + HMAC-SHA256 (encrypt-then-MAC) streaming file helpers ----

static bool encBegin(EncW& w, const char* path, const uint8_t* hdr, size_t hl, const uint8_t* iv) {
  w.ok = false; w.nc = 0;
  w.tmp = (uint8_t*)malloc(4096);
  if (!w.tmp) return false;
  w.f = LittleFS.open(path, "w");
  if (!w.f) { free(w.tmp); w.tmp = nullptr; return false; }
  mbedtls_aes_init(&w.aes); mbedtls_aes_setkey_enc(&w.aes, encKey, 256);
  mbedtls_md_init(&w.md); mbedtls_md_setup(&w.md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&w.md, macKey, 32);
  memcpy(w.ctr, iv, 16); memset(w.blk, 0, 16);
  mbedtls_md_hmac_update(&w.md, hdr, hl);                             // the header is authenticated, not encrypted
  w.ok = w.f.write(hdr, hl) == hl;
  return w.ok;
}
static bool encWrite(EncW& w, const uint8_t* p, size_t n) {
  while (w.ok && n) {
    size_t k = n < 4096 ? n : 4096;
    mbedtls_aes_crypt_ctr(&w.aes, k, &w.nc, w.ctr, w.blk, p, w.tmp);
    mbedtls_md_hmac_update(&w.md, w.tmp, k);
    w.ok = w.f.write(w.tmp, k) == k;
    p += k; n -= k;
  }
  return w.ok;
}
static bool encEnd(EncW& w, const char* path) {
  uint8_t tag[32];
  mbedtls_md_hmac_finish(&w.md, tag);
  if (w.ok) w.ok = w.f.write(tag, 32) == 32;
  w.f.close();
  mbedtls_md_free(&w.md); mbedtls_aes_free(&w.aes);
  if (w.tmp) free(w.tmp);
  w.tmp = nullptr;
  if (!w.ok) LittleFS.remove(path);
  return w.ok;
}
static bool decBegin(EncR& r, File& f, const uint8_t* hdr, size_t hl, const uint8_t* iv) {
  r.f = f; r.nc = 0;
  r.tmp = (uint8_t*)malloc(4096);
  if (!r.tmp) return false;
  mbedtls_aes_init(&r.aes); mbedtls_aes_setkey_enc(&r.aes, encKey, 256);
  mbedtls_md_init(&r.md); mbedtls_md_setup(&r.md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&r.md, macKey, 32);
  memcpy(r.ctr, iv, 16); memset(r.blk, 0, 16);
  mbedtls_md_hmac_update(&r.md, hdr, hl);
  return true;
}
static bool decRead(EncR& r, uint8_t* dst, size_t n) {
  while (n) {
    size_t k = n < 4096 ? n : 4096;
    if (r.f.read(r.tmp, k) != k) return false;
    mbedtls_md_hmac_update(&r.md, r.tmp, k);
    mbedtls_aes_crypt_ctr(&r.aes, k, &r.nc, r.ctr, r.blk, r.tmp, dst);
    dst += k; n -= k;
  }
  return true;
}
static bool decEnd(EncR& r) {                                         // verifies the tag; data is only trusted if this is true
  uint8_t tag[32], got[32];
  mbedtls_md_hmac_finish(&r.md, tag);
  bool ok = r.f.read(got, 32) == 32 && ctEqB(tag, got, 32);
  mbedtls_md_free(&r.md); mbedtls_aes_free(&r.aes);
  if (r.tmp) free(r.tmp);
  r.tmp = nullptr;
  return ok;
}

// ---- blocklist file ('ABL4'): header | AES-256-CTR encrypted sorted hash table | HMAC-SHA256 tag ----
// The table lives in PSRAM while the router runs; this file is its encrypted copy, loaded and verified (MAC) at boot.
struct BlHdr4 { char magic[4]; uint32_t count, payloadBytes, rawBytes; uint8_t iv[16]; };   // 'ABL4'

static void* blRealloc(void* p, size_t n) {
  return psramFound() ? heap_caps_realloc(p, n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) : heap_caps_realloc(p, n, MALLOC_CAP_8BIT);
}

static void blSave() {                                                 // write the finished table to flash (it stays in PSRAM)
  if (!blFsOk || !blReady || !keyOk || !bl.tab) return;
  dbgSet(4);
  const uint32_t n = bl.count;
  const size_t payload = (size_t)n * HB;
  size_t need = sizeof(BlHdr4) + payload + 32 + 32768;
  logMsg(String("Saving blocklist to flash: ") + n + " domains, " + (payload + 1023) / 1024 + " KB (" + memNote() + ")");
  size_t freeB = LittleFS.totalBytes() - LittleFS.usedBytes();
  if (freeB < need) {                                                  // no room for old and new copy: give up the old one first
    LittleFS.remove("/bl.bin"); LittleFS.remove("/bl.tmp"); blFileBytes = 0;
    freeB = LittleFS.totalBytes() - LittleFS.usedBytes();
  }
  if (freeB < need) {
    logMsg(String("Blocklist needs ") + need / 1024 + " KB of flash but only " + freeB / 1024 + " KB are free: it stays in PSRAM and is lost on reboot");
    blWhy = String("it needs ") + need / 1024 + " KB but only " + freeB / 1024 + " KB of the flash volume are free";
    blSaved = false; dbgSet(0);
    return;
  }
  BlHdr4 h; memcpy(h.magic, "ABL4", 4); h.count = n; h.payloadBytes = (uint32_t)payload; h.rawBytes = bl.rawBytes;
  esp_fill_random(h.iv, 16);
  EncW w;
  if (!encBegin(w, "/bl.tmp", (const uint8_t*)&h, sizeof(h), h.iv)) { blWhy = "the file could not be created in flash"; logMsg("Saving blocklist failed (cannot create file)"); dbgSet(0); return; }
  bool ok = true; const uint8_t* p = bl.tab; size_t left = payload;
  while (left && ok) {
    size_t k = left < 16384 ? left : 16384;
    ok = encWrite(w, p, k); p += k; left -= k;
    vTaskDelay(pdMS_TO_TICKS(4));                                     // flash writes stall both cores: pace them so Wi-Fi keeps up
  }
  ok = encEnd(w, "/bl.tmp") && ok;
  if (!ok) { LittleFS.remove("/bl.tmp"); blWhy = "writing to flash failed"; logMsg("Saving blocklist failed"); dbgSet(0); return; }
  LittleFS.remove("/bl.bin");
  LittleFS.rename("/bl.tmp", "/bl.bin");
  blFileBytes = (uint32_t)(sizeof(h) + payload + 32);
  blSaved = true; blWhy = "";
  dbgSet(0);
  logMsg(String("Blocklist stored in flash (encrypted): ") + n + " domains, " + blFileBytes / 1024 + " KB");
}

static void blSaveTask(void*) { blSave(); dbgSet(0); blSaving = false; vTaskDelete(nullptr); }
static void blSaveStart() {
  if (blSaving) return;
  blSaving = true;
  if (xTaskCreatePinnedToCore(blSaveTask, "blsave", 9216, NULL, 1, NULL, 1) != pdPASS) { blSave(); blSaving = false; }
}

static void blLoadFlash() {                                            // verify the saved file and load the table into PSRAM
  if (!blFsOk || !keyOk || !LittleFS.exists("/bl.bin")) return;
  File f = LittleFS.open("/bl.bin", "r");
  if (!f) return;
  BlHdr4 h;
  const size_t fsz = f.size();
  if (f.read((uint8_t*)&h, sizeof(h)) != sizeof(h) || memcmp(h.magic, "ABL4", 4) != 0 || h.count == 0 || h.count > 4000000UL ||
      h.payloadBytes != h.count * (uint32_t)HB || fsz != sizeof(h) + (size_t)h.payloadBytes + 32) {
    f.close();
    logMsg("Saved blocklist is in an older or unknown format: removed, please load the lists again");
    blWhy = "the saved list had an older format and was removed; load the lists again";
    LittleFS.remove("/bl.bin"); blFileBytes = 0;
    return;
  }
  uint8_t* tab = tabAlloc((size_t)h.payloadBytes + 8);
  if (!tab) { f.close(); logMsg("Not enough memory for the saved blocklist"); blWhy = "not enough free PSRAM for the saved list"; return; }
  EncR r;
  bool ok = decBegin(r, f, (const uint8_t*)&h, sizeof(h), h.iv);
  if (ok) {
    uint8_t* p = tab; size_t left = h.payloadBytes;
    while (ok && left) {
      size_t k = left < 65536 ? left : 65536;
      ok = decRead(r, p, k); p += k; left -= k;
      vTaskDelay(1);
    }
    ok = decEnd(r) && ok;                                             // MAC check: wrong key or damaged data is rejected
  }
  f.close();
  if (ok) {                                                           // binary search needs a sorted table
    uint64_t prev = tabGet(tab, 0);
    for (uint32_t i = 1; i < h.count; i++) { uint64_t v = tabGet(tab, i); if (v <= prev) { ok = false; break; } prev = v; }
  }
  if (!ok) { tabFree(tab); logMsg("Saved blocklist failed its integrity check, ignoring it"); return; }
  xSemaphoreTake(blMtx, portMAX_DELAY);
  blFree();
  bl.tab = tab; bl.cap = bl.count = bl.sorted = h.count; bl.rawBytes = h.rawBytes; bl.inPsram = psramFound();
  blReady = true; blSaved = true; blFileBytes = (uint32_t)fsz;
  xSemaphoreGive(blMtx);
  logMsg(String("Blocklist loaded into PSRAM from flash: ") + bl.count + " domains");
}

// ---- DNS cache: PSRAM, TTL aware, serves stale data when the upstream is down, encrypted persistence ----
static CEnt* cache = nullptr;
static int cacheCap = 0;
static SemaphoreHandle_t cacheMtx = nullptr;
static volatile uint32_t cacheHits = 0, cacheMiss = 0, cacheStaleServed = 0, cacheNew = 0;
static volatile uint32_t blPauseUntil = 0;

// Walks all resource records of a DNS message. Optionally lowers TTLs by `elapsed` seconds or forces them to
// `fixedTtl`, and reports the smallest TTL. Returns false for malformed messages.
static bool dnsWalkTtl(uint8_t* p, int len, uint32_t elapsed, uint32_t fixedTtl, uint32_t* minTtl) {
  if (len < 12) return false;
  int qd = (p[4] << 8) | p[5], rr = ((p[6] << 8) | p[7]) + ((p[8] << 8) | p[9]) + ((p[10] << 8) | p[11]);
  int pos = 12;
  auto skipName = [&](int& ps) -> bool {
    for (;;) {
      if (ps >= len) return false;
      uint8_t l = p[ps];
      if (l == 0) { ps++; return true; }
      if ((l & 0xC0) == 0xC0) { ps += 2; return ps <= len; }
      if (l & 0xC0) return false;
      ps += l + 1;
    }
  };
  for (int i = 0; i < qd; i++) { if (!skipName(pos)) return false; pos += 4; if (pos > len) return false; }
  uint32_t mn = 0xFFFFFFFFu;
  for (int i = 0; i < rr; i++) {
    if (!skipName(pos) || pos + 10 > len) return false;
    uint16_t type = (p[pos] << 8) | p[pos + 1];
    uint32_t ttl = ((uint32_t)p[pos + 4] << 24) | ((uint32_t)p[pos + 5] << 16) | ((uint32_t)p[pos + 6] << 8) | p[pos + 7];
    uint16_t rdl = (p[pos + 8] << 8) | p[pos + 9];
    if (type != 41) {                                                 // the EDNS OPT pseudo-record has no TTL
      if (ttl < mn) mn = ttl;
      uint32_t nt = ttl;
      if (fixedTtl) nt = fixedTtl; else if (elapsed) nt = ttl > elapsed ? ttl - elapsed : 1;
      if (nt != ttl) { p[pos + 4] = nt >> 24; p[pos + 5] = nt >> 16; p[pos + 6] = nt >> 8; p[pos + 7] = nt; }
    }
    pos += 10 + rdl;
    if (pos > len) return false;
  }
  if (minTtl) *minTtl = mn;
  return true;
}
static uint64_t fnv64(const char* s, uint16_t qt, uint16_t qc) {
  uint64_t h = 1469598103934665603ULL;
  for (; *s; s++) { h ^= (uint8_t)*s; h *= 1099511628211ULL; }
  h ^= qt; h *= 1099511628211ULL; h ^= qc; h *= 1099511628211ULL;
  return h ? h : 1;
}
static void cacheInit() {
  cacheMtx = xSemaphoreCreateMutex();
  int want = psramFound() ? 1024 : 32;
  cache = (CEnt*)blAlloc((size_t)want * sizeof(CEnt));
  if (cache) { memset(cache, 0, (size_t)want * sizeof(CEnt)); cacheCap = want; }
}
static CEnt* cacheSlot(uint64_t key, bool forInsert) {                // 8-way probing in a flat table
  int base = (int)((key >> 8) % (uint64_t)cacheCap);
  CEnt* oldest = nullptr;
  for (int i = 0; i < 8; i++) {
    CEnt* e = &cache[(base + i) % cacheCap];
    if (e->len && e->key == key) return e;
    if (forInsert) {
      if (!e->len) return e;
      if (!oldest || (int32_t)(e->stored - oldest->stored) < 0) oldest = e;
    }
  }
  return forInsert ? oldest : nullptr;
}
// Builds a reply from the cache. Fresh entries get their TTLs reduced by their age; with allowStale expired
// entries are served as well (TTL 30 s), which keeps names resolving while the upstream is unreachable.
static int cacheReply(uint64_t key, uint16_t origId, bool allowStale, uint8_t* out, bool* wasStale) {
  if (!cache || xSemaphoreTake(cacheMtx, 0) != pdTRUE) return 0;
  int n = 0;
  CEnt* e = cacheSlot(key, false);
  if (e) {
    uint32_t el = (millis() - e->stored) / 1000;
    bool fresh = el < e->ttl;
    if (fresh || allowStale) {
      memcpy(out, e->pkt, e->len); n = e->len;
      out[0] = origId >> 8; out[1] = origId & 0xFF;
      if (fresh) dnsWalkTtl(out, n, el, 0, nullptr); else dnsWalkTtl(out, n, 0, 30, nullptr);
      *wasStale = !fresh;
    }
  }
  xSemaphoreGive(cacheMtx);
  return n;
}
static void cacheStore(uint64_t key, const uint8_t* pkt, int len, uint32_t ttl) {
  if (!cache || len > CPKT || xSemaphoreTake(cacheMtx, 0) != pdTRUE) return;
  CEnt* e = cacheSlot(key, true);
  if (e) { e->key = key; e->stored = millis(); e->ttl = ttl; e->len = len; memcpy(e->pkt, pkt, len); cacheNew = cacheNew + 1; }
  xSemaphoreGive(cacheMtx);
}

struct DcHdr { char magic[4]; uint32_t count; uint8_t iv[16]; };     // 'DNC1'
static void cacheSave() {
  if (!blFsOk || !keyOk || !cache) return;
  uint32_t cnt = 0; size_t pay = 0;
  for (int i = 0; i < cacheCap; i++) if (cache[i].len) { cnt++; pay += 14 + cache[i].len; }
  if (!cnt) return;
  size_t need = sizeof(DcHdr) + pay + 32 + 32768;
  size_t freeB = LittleFS.totalBytes() - LittleFS.usedBytes();
  if (freeB < need && LittleFS.exists("/dns.bin")) { LittleFS.remove("/dns.bin"); freeB = LittleFS.totalBytes() - LittleFS.usedBytes(); }
  if (freeB < need) return;
  DcHdr h; memcpy(h.magic, "DNC1", 4); h.count = cnt; esp_fill_random(h.iv, 16);
  EncW w;
  if (!encBegin(w, "/dns.tmp", (const uint8_t*)&h, sizeof(h), h.iv)) return;
  static uint8_t rec[14 + CPKT];
  uint32_t wrote = 0;
  for (int i = 0; i < cacheCap && wrote < cnt && w.ok; i++) {           // one entry at a time so DNS lookups are never blocked for long
    int len = 0;
    xSemaphoreTake(cacheMtx, portMAX_DELAY);
    if (cache[i].len) {
      len = cache[i].len;
      memcpy(rec, &cache[i].key, 8); memcpy(rec + 8, &cache[i].ttl, 4);
      rec[12] = len >> 8; rec[13] = len & 0xFF;
      memcpy(rec + 14, cache[i].pkt, len);
    }
    xSemaphoreGive(cacheMtx);
    if (len) { encWrite(w, rec, 14 + len); wrote++; }
  }
  bool ok = (wrote == cnt);
  ok = encEnd(w, "/dns.tmp") && ok;
  if (!ok) { LittleFS.remove("/dns.tmp"); return; }
  LittleFS.remove("/dns.bin");
  LittleFS.rename("/dns.tmp", "/dns.bin");
  logMsg(String("DNS cache saved: ") + cnt + " records");
}
static void cacheLoad() {                                              // restored records start out "expired": used when the upstream is unreachable
  if (!blFsOk || !keyOk || !cache || !LittleFS.exists("/dns.bin")) return;
  File f = LittleFS.open("/dns.bin", "r");
  if (!f) return;
  DcHdr h;
  if (f.size() < (int)(sizeof(h) + 32) || f.read((uint8_t*)&h, sizeof(h)) != sizeof(h) || memcmp(h.magic, "DNC1", 4) != 0 || h.count > 100000) { f.close(); return; }
  EncR r; uint32_t loaded = 0;
  bool ok = decBegin(r, f, (const uint8_t*)&h, sizeof(h), h.iv);
  if (ok) {
    static uint8_t rec[14 + CPKT];
    for (uint32_t i = 0; i < h.count; i++) {
      if (!decRead(r, rec, 14)) { ok = false; break; }
      uint64_t key; uint32_t ttl;
      memcpy(&key, rec, 8); memcpy(&ttl, rec + 8, 4);
      int len = ((int)rec[12] << 8) | rec[13];
      if (len < 12 || len > CPKT || !decRead(r, rec + 14, len)) { ok = false; break; }
      CEnt* e = cacheSlot(key, true);
      if (e) { e->key = key; e->ttl = ttl; e->len = len; memcpy(e->pkt, rec + 14, len); e->stored = millis() - (ttl + 1) * 1000UL; loaded++; }
    }
    ok = decEnd(r) && ok;
  }
  f.close();
  if (!ok) { memset(cache, 0, (size_t)cacheCap * sizeof(CEnt)); logMsg("Saved DNS cache failed its integrity check, ignoring it"); return; }
  logMsg(String("DNS cache restored: ") + loaded + " records");
}

// ---- local DNS records (persistent in NVS) and per-client statistics ----
struct LRec { char name[64]; uint32_t ip; };
static LRec lrec[32];
static volatile int lrecN = 0;
static bool normHost(char* d, size_t& n) {                            // like normDomain, but a single label is fine ("nas")
  while (n && d[n - 1] == '.') n--;
  if (n < 1 || n > 62) return false;
  for (size_t i = 0; i < n; i++) {
    char c = d[i];
    if (c >= 'A' && c <= 'Z') { c += 32; d[i] = c; }
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') continue;
    if (c == '.' && i > 0 && d[i - 1] != '.') continue;
    return false;
  }
  d[n] = 0;
  return true;
}
static void recordsParse(const String& txt) {                         // lines of "name ip" (or "ip name"); router.lan is always present
  lrecN = 0;
  int n = 0, i = 0, L = txt.length();
  while (i < L && n < 31) {
    int j = txt.indexOf('\n', i);
    if (j < 0) j = L;
    String line = txt.substring(i, j);
    i = j + 1;
    line.trim();
    int sp = line.indexOf(' ');
    if (sp < 1) sp = line.indexOf('\t');
    if (sp < 1) continue;
    String t1 = line.substring(0, sp), t2 = line.substring(sp + 1);
    t2.trim();
    IPAddress ip; String host;
    if (ip.fromString(t1)) host = t2; else if (ip.fromString(t2)) host = t1; else continue;
    if (host.length() < 1 || host.length() > 62) continue;
    char buf[64]; host.toCharArray(buf, sizeof(buf));
    size_t ln = strlen(buf);
    if (!normHost(buf, ln)) continue;
    strlcpy(lrec[n].name, buf, 64); lrec[n].ip = (uint32_t)ip; n++;
  }
  strlcpy(lrec[n].name, "router.lan", 64); lrec[n].ip = (uint32_t)apIp(); n++;
  lrecN = n;
}
static bool lrecFind(const char* name, uint32_t* ip) {
  for (int i = 0; i < lrecN; i++) if (!strcmp(lrec[i].name, name)) { *ip = lrec[i].ip; return true; }
  return false;
}
struct CliStat { uint32_t ip, q, b; };
static CliStat cst[16];
static void cliCount(uint32_t ip, bool blocked) {
  int fr = -1, low = 0;
  for (int i = 0; i < 16; i++) {
    if (cst[i].ip == ip) { cst[i].q++; if (blocked) cst[i].b++; return; }
    if (!cst[i].ip && fr < 0) fr = i;
    if (cst[i].q < cst[low].q) low = i;
  }
  int sl = fr >= 0 ? fr : low;
  cst[sl].ip = ip; cst[sl].q = 1; cst[sl].b = blocked ? 1 : 0;
}

// ---- DNS query log: RAM only, optional ----
struct QEnt { uint32_t t, ip; uint16_t qt; uint8_t code; char name[49]; };   // 64 bytes; code: 0 forwarded, 1 blocked, 2 cache, 3 stale cache, 4 local
static QEnt* qlog = nullptr;
static const int QN = 200;
static volatile uint16_t qHead = 0, qCnt = 0;
static portMUX_TYPE qMux = portMUX_INITIALIZER_UNLOCKED;
static void qlogInit() {
  qlog = (QEnt*)blAlloc((size_t)QN * sizeof(QEnt));
  if (qlog) memset(qlog, 0, (size_t)QN * sizeof(QEnt));
}
static void qlogAdd(uint32_t ip, const char* name, uint16_t qt, uint8_t code) {
  if (!qlog || !cfg.qlog) return;
  portENTER_CRITICAL(&qMux);
  QEnt& e = qlog[qHead];
  e.t = millis() / 1000; e.ip = ip; e.qt = qt; e.code = code;
  strlcpy(e.name, name, sizeof(e.name));
  qHead = (uint16_t)((qHead + 1) % QN);
  if (qCnt < QN) qCnt = qCnt + 1;
  portEXIT_CRITICAL(&qMux);
}

// ---- allowlist + lookup ----
static void allowParse(const String& txt) {
  allowN = 0;
  int n = 0, i = 0, L = txt.length();
  while (i < L && n < 32) {
    int j = txt.indexOf('\n', i);
    if (j < 0) j = L;
    String t = txt.substring(i, j);
    i = j + 1;
    t.trim();
    if (t.length() < 3 || t.length() > 62) continue;
    char buf[64]; t.toCharArray(buf, sizeof(buf));
    size_t ln = strlen(buf);
    if (normDomain(buf, ln)) strlcpy(allowArr[n++], buf, 64);
  }
  allowN = n;
}
static bool isAllowed(const char* name) {
  const char* s = name;
  for (;;) {
    for (int i = 0; i < allowN; i++) if (!strcmp(allowArr[i], s)) return true;
    s = strchr(s, '.');
    if (!s) return false;
    s++;
  }
}
static bool isBlocked(const char* name) {
  if (!blReady || isAllowed(name)) return false;
  if (blPauseUntil && (int32_t)(millis() - blPauseUntil) < 0) return false;     // temporarily paused from the dashboard
  if (xSemaphoreTake(blMtx, 0) != pdTRUE) return false;                // list is being replaced: let it through
  bool hit = false;
  if (blReady && bl.tab) {
    const char* sfx = name;
    while (strchr(sfx, '.')) {                                         // a.b.com -> a.b.com, b.com (never the bare TLD)
      if (tabFind(bl.tab, bl.count, hash48(sfx))) { hit = true; break; }
      sfx = strchr(sfx, '.') + 1;
    }
  }
  xSemaphoreGive(blMtx);
  return hit;
}

// ---- DNS proxy: UDP/53 on the AP address only ----
struct Pend { uint16_t origId, newId; uint32_t t; struct sockaddr_in cli; bool used, cacheable; uint64_t key; };
static Pend pend[48];
static int dnsSock = -1, upSock = -1;
static uint32_t up1 = 0, up2 = 0;
static uint8_t upSel = 0, toStreak = 0;

static bool dnsName(const uint8_t* p, int len, int& pos, char* out, int outMax) {
  int o = 0;
  for (;;) {
    if (pos >= len) return false;
    uint8_t l = p[pos++];
    if (l == 0) break;
    if (l & 0xC0) return false;                                      // no compression pointers in a question
    if (pos + l > len || o + l + 2 >= outMax) return false;
    if (o) out[o++] = '.';
    for (int k = 0; k < l; k++) { char c = (char)p[pos++]; if (c >= 'A' && c <= 'Z') c += 32; out[o++] = c; }
  }
  out[o] = 0;
  return o > 0;
}

// mode 0 = sinkhole (A -> 0.0.0.0, AAAA -> ::), 1 = local record (A -> ip, other types: empty answer), 2 = NXDOMAIN
static int buildReply(const uint8_t* q, int qEnd, uint16_t qtype, uint8_t* out, uint8_t mode, uint32_t ip) {
  memcpy(out, q, qEnd);
  out[2] = 0x80 | (q[2] & 0x78) | (q[2] & 0x01);                     // QR + opcode + RD
  out[3] = (mode == 2) ? 0x83 : 0x80;                                // RA + NOERROR / NXDOMAIN
  bool ans = (mode != 2) && (qtype == 1 || (qtype == 28 && mode == 0));
  out[6] = 0; out[7] = ans ? 1 : 0; out[8] = out[9] = out[10] = out[11] = 0;
  int n = qEnd;
  if (ans) {
    out[n++] = 0xC0; out[n++] = 0x0C;
    out[n++] = qtype >> 8; out[n++] = qtype & 0xFF;
    out[n++] = 0; out[n++] = 1;
    out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = (mode == 1) ? 30 : 60;
    int rl = (qtype == 1) ? 4 : 16;
    out[n++] = 0; out[n++] = rl;
    if (qtype == 1 && mode == 1) { memcpy(out + n, &ip, 4); n += 4; }
    else for (int k = 0; k < rl; k++) out[n++] = 0;
  }
  return n;
}

static void dnsHandleClient() {
  static uint8_t buf[1500], out[CPKT + 100];
  struct sockaddr_in cli; socklen_t cl = sizeof(cli);
  int n = recvfrom(dnsSock, buf, sizeof(buf), 0, (struct sockaddr*)&cli, &cl);
  if (n < 12) return;
  dnsQ = dnsQ + 1;
  uint32_t cip = cli.sin_addr.s_addr;

  char name[256]; uint16_t qt = 0, qc = 0; int qEnd = 0; bool parsed = false;
  uint16_t flags = ((uint16_t)buf[2] << 8) | buf[3];
  if (!(flags & 0x8000) && ((flags >> 11) & 0xF) == 0 && buf[4] == 0 && buf[5] == 1) {
    int pos = 12;
    if (dnsName(buf, n, pos, name, sizeof(name)) && pos + 4 <= n) {
      qt = ((uint16_t)buf[pos] << 8) | buf[pos + 1];
      qc = ((uint16_t)buf[pos + 2] << 8) | buf[pos + 3];
      qEnd = pos + 4; parsed = true;
    }
  }

  uint64_t key = 0;
  if (parsed && setupMode) {                                         // captive portal: every name resolves to this router
    int m = buildReply(buf, qEnd, qt, out, 1, (uint32_t)apIp());
    sendto(dnsSock, out, m, 0, (struct sockaddr*)&cli, sizeof(cli));
    return;
  }
  if (parsed) {
    uint32_t lip;
    if (!strcmp(name, "use-application-dns.net")) {                  // Firefox canary: NXDOMAIN tells it to keep DNS-over-HTTPS off
      qlogAdd(cip, name, qt, 4);
      int m = buildReply(buf, qEnd, qt, out, 2, 0);
      sendto(dnsSock, out, m, 0, (struct sockaddr*)&cli, sizeof(cli));
      cliCount(cip, false);
      return;
    }
    if (lrecFind(name, &lip)) {                                      // local record
      qlogAdd(cip, name, qt, 4);
      int m = buildReply(buf, qEnd, qt, out, 1, lip);
      sendto(dnsSock, out, m, 0, (struct sockaddr*)&cli, sizeof(cli));
      cliCount(cip, false);
      return;
    }
    if (isBlocked(name)) {                                           // sinkhole
      qlogAdd(cip, name, qt, 1);
      int m = buildReply(buf, qEnd, qt, out, 0, 0);
      sendto(dnsSock, out, m, 0, (struct sockaddr*)&cli, sizeof(cli));
      dnsBlocked = dnsBlocked + 1;
      strlcpy(recentBl[recentHead % 12], name, 64);
      recentHead = (uint8_t)((recentHead + 1) % 12);
      cliCount(cip, true);
      return;
    }
    key = fnv64(name, qt, qc);
    bool stale = false;
    uint16_t oid = ((uint16_t)buf[0] << 8) | buf[1];
    int m = cacheReply(key, oid, !staUp, out, &stale);               // upstream down: expired answers beat no answer
    if (m > 0) {
      sendto(dnsSock, out, m, 0, (struct sockaddr*)&cli, sizeof(cli));
      if (stale) cacheStaleServed = cacheStaleServed + 1; else cacheHits = cacheHits + 1;
      qlogAdd(cip, name, qt, stale ? 3 : 2);
      cliCount(cip, false);
      return;
    }
    cacheMiss = cacheMiss + 1;
  }
  cliCount(cip, false);

  int perCli = 0;
  for (int i = 0; i < 48; i++) if (pend[i].used && pend[i].cli.sin_addr.s_addr == cip) perCli++;
  if (perCli >= 16) return;                                          // one noisy device must not fill the whole table
  int slot = -1;                                                     // forward upstream with a fresh random ID
  for (int i = 0; i < 48; i++) if (!pend[i].used) { slot = i; break; }
  if (slot < 0) return;                                              // table full: the client will retry
  uint16_t nid;
  for (int tries = 0; ; tries++) {
    nid = (uint16_t)(esp_random() & 0xFFFF);
    bool clash = false;
    for (int i = 0; i < 48; i++) if (pend[i].used && pend[i].newId == nid) clash = true;
    if (!clash || tries > 8) break;
  }
  pend[slot].origId = ((uint16_t)buf[0] << 8) | buf[1];
  pend[slot].newId = nid; pend[slot].t = millis(); pend[slot].cli = cli; pend[slot].used = true;
  pend[slot].cacheable = parsed; pend[slot].key = key;
  buf[0] = nid >> 8; buf[1] = nid & 0xFF;
  struct sockaddr_in up; memset(&up, 0, sizeof(up));
  up.sin_family = AF_INET; up.sin_port = htons(53); up.sin_addr.s_addr = upSel ? up2 : up1;
  sendto(upSock, buf, n, 0, (struct sockaddr*)&up, sizeof(up));
  dnsFwd = dnsFwd + 1;
  if (parsed) qlogAdd(cip, name, qt, 0);
}

static void dnsHandleUpstream() {
  static uint8_t buf[1500];
  struct sockaddr_in src; socklen_t sl = sizeof(src);
  int n = recvfrom(upSock, buf, sizeof(buf), 0, (struct sockaddr*)&src, &sl);
  if (n < 12) return;
  if (src.sin_addr.s_addr != up1 && src.sin_addr.s_addr != up2) return;       // only our resolvers may answer
  uint16_t id = ((uint16_t)buf[0] << 8) | buf[1];
  for (int i = 0; i < 48; i++) {
    if (pend[i].used && pend[i].newId == id) {
      { uint32_t lat = millis() - pend[i].t; dnsLatMs = dnsLatMs ? (dnsLatMs * 7 + lat) / 8 : lat; }   // moving average
      bool okHdr = pend[i].cacheable && n <= CPKT && (buf[2] & 0x80) && !(buf[2] & 0x02);
      int rcode = buf[3] & 0x0F, ancnt = (buf[6] << 8) | buf[7], nscnt = (buf[8] << 8) | buf[9];
      if (okHdr && ((rcode == 0 && ancnt > 0) || (rcode == 3 && nscnt > 0))) {         // answer, or NXDOMAIN with its SOA record
        uint32_t mn = 0;
        if (dnsWalkTtl(buf, n, 0, 0, &mn) && mn != 0xFFFFFFFFu && mn > 0) {
          uint32_t ttl = mn < 20 ? 20 : (mn > 3600 ? 3600 : mn);
          if (rcode == 3 && ttl > 300) ttl = 300;                                      // negative answers: 5 minutes at most
          cacheStore(pend[i].key, buf, n, ttl);
        }
      }
      buf[0] = pend[i].origId >> 8; buf[1] = pend[i].origId & 0xFF;
      sendto(dnsSock, buf, n, 0, (struct sockaddr*)&pend[i].cli, sizeof(pend[i].cli));
      pend[i].used = false; toStreak = 0;
      return;
    }
  }
}

static void dnsTask(void*) {
  static uint8_t sout[CPKT + 100];
  for (;;) {
    fd_set rf; FD_ZERO(&rf); FD_SET(dnsSock, &rf); FD_SET(upSock, &rf);
    struct timeval tv; tv.tv_sec = 0; tv.tv_usec = 200000;
    int mx = (dnsSock > upSock ? dnsSock : upSock) + 1;
    int r = select(mx, &rf, NULL, NULL, &tv);
    if (r > 0) {
      if (FD_ISSET(dnsSock, &rf)) dnsHandleClient();
      if (FD_ISSET(upSock, &rf)) dnsHandleUpstream();
    }
    uint32_t now = millis();
    for (int i = 0; i < 48; i++) {
      if (pend[i].used && now - pend[i].t > 2000) {
        if (pend[i].cacheable) {                                                  // no answer in time: fall back to a stale cached one
          bool st = false;
          int m = cacheReply(pend[i].key, pend[i].origId, true, sout, &st);
          if (m > 0) { sendto(dnsSock, sout, m, 0, (struct sockaddr*)&pend[i].cli, sizeof(pend[i].cli)); cacheStaleServed = cacheStaleServed + 1; }
        }
        pend[i].used = false; dnsTimeouts = dnsTimeouts + 1;
        if (++toStreak >= 3) { toStreak = 0; upSel ^= 1; logMsg(String("DNS upstream switched to ") + (upSel ? cfg.dns2 : cfg.dns1)); }
      }
    }
  }
}

// ---- DNS over TCP (large answers, some resolvers): same filtering, plain TCP forward, no caching ----
static int dnsTcpSock = -1;
static bool tcpReadAll(int fd, uint8_t* b, int n) {
  int got = 0;
  while (got < n) { int r = recv(fd, b + got, n - got, 0); if (r <= 0) return false; got += r; }
  return true;
}
static bool tcpSendAll(int fd, const uint8_t* b, int n) {
  int sent = 0;
  while (sent < n) { int r = send(fd, b + sent, n - sent, 0); if (r <= 0) return false; sent += r; }
  return true;
}
static bool dnsLocalAnswer(const uint8_t* q, int n, uint8_t* out, int* outLen, uint32_t cip) {   // true = answered here
  if (n < 12) return false;
  uint16_t flags = ((uint16_t)q[2] << 8) | q[3];
  if ((flags & 0x8000) || ((flags >> 11) & 0xF) != 0 || q[4] != 0 || q[5] != 1) return false;
  char name[256]; int pos = 12;
  if (!dnsName(q, n, pos, name, sizeof(name)) || pos + 4 > n) return false;
  uint16_t qt = ((uint16_t)q[pos] << 8) | q[pos + 1];
  int qEnd = pos + 4; uint32_t lip;
  if (!strcmp(name, "use-application-dns.net")) { qlogAdd(cip, name, qt, 4); *outLen = buildReply(q, qEnd, qt, out, 2, 0); cliCount(cip, false); return true; }
  if (lrecFind(name, &lip)) { qlogAdd(cip, name, qt, 4); *outLen = buildReply(q, qEnd, qt, out, 1, lip); cliCount(cip, false); return true; }
  if (isBlocked(name)) {
    qlogAdd(cip, name, qt, 1);
    *outLen = buildReply(q, qEnd, qt, out, 0, 0);
    dnsBlocked = dnsBlocked + 1;
    strlcpy(recentBl[recentHead % 12], name, 64);
    recentHead = (uint8_t)((recentHead + 1) % 12);
    cliCount(cip, true);
    return true;
  }
  qlogAdd(cip, name, qt, 0);
  return false;
}
static int dnsTcpForward(const uint8_t* q, int n, uint8_t* r, int rmax) {
  int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) return 0;
  struct timeval tv; tv.tv_sec = 3; tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  struct sockaddr_in a; memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr.s_addr = upSel ? up2 : up1;
  int res = 0;
  if (connect(fd, (struct sockaddr*)&a, sizeof(a)) == 0) {
    uint8_t lh[2] = {(uint8_t)(n >> 8), (uint8_t)n};
    uint8_t rh[2];
    if (tcpSendAll(fd, lh, 2) && tcpSendAll(fd, q, n) && tcpReadAll(fd, rh, 2)) {
      int rl = (rh[0] << 8) | rh[1];
      if (rl >= 12 && rl <= rmax && tcpReadAll(fd, r, rl)) res = rl;
    }
  }
  close(fd);
  return res;
}
static void dnsTcpTask(void*) {
  static uint8_t q[1500], r[1500], out[CPKT + 100];
  for (;;) {
    struct sockaddr_in ca; socklen_t cl = sizeof(ca);
    int c = accept(dnsTcpSock, (struct sockaddr*)&ca, &cl);
    if (c < 0) { vTaskDelay(pdMS_TO_TICKS(100)); continue; }
    struct timeval tv; tv.tv_sec = 5; tv.tv_usec = 0;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    uint32_t cip = ca.sin_addr.s_addr;
    for (int served = 0; served < 8; served++) {                       // a few queries per connection
      uint8_t lh[2];
      if (!tcpReadAll(c, lh, 2)) break;
      int len = (lh[0] << 8) | lh[1];
      if (len < 12 || len > (int)sizeof(q) || !tcpReadAll(c, q, len)) break;
      dnsQ = dnsQ + 1;
      int m = 0;
      if (dnsLocalAnswer(q, len, out, &m, cip)) {
        uint8_t h[2] = {(uint8_t)(m >> 8), (uint8_t)m};
        if (!tcpSendAll(c, h, 2) || !tcpSendAll(c, out, m)) break;
        continue;
      }
      cliCount(cip, false);
      int rl = dnsTcpForward(q, len, r, sizeof(r));
      if (rl <= 0) break;
      uint8_t h[2] = {(uint8_t)(rl >> 8), (uint8_t)rl};
      if (!tcpSendAll(c, h, 2) || !tcpSendAll(c, r, rl)) break;
    }
    close(c);
  }
}
// Tasks that never touch the flash can keep their stack in PSRAM: internal RAM is scarce and Wi-Fi needs it for packets.
static void startPsTask(TaskFunction_t fn, const char* name, uint32_t stack, UBaseType_t prio) {
  if (psramFound() && xTaskCreatePinnedToCoreWithCaps(fn, name, stack, NULL, prio, NULL, 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) == pdPASS) return;
  xTaskCreatePinnedToCore(fn, name, stack, NULL, prio, NULL, 1);
}
static void dnsTcpStart() {
  dnsTcpSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (dnsTcpSock < 0) return;
  int one = 1;
  setsockopt(dnsTcpSock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a; memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr.s_addr = (uint32_t)apIp();
  if (bind(dnsTcpSock, (struct sockaddr*)&a, sizeof(a)) < 0 || listen(dnsTcpSock, 4) < 0) {
    logMsg("DNS over TCP unavailable"); close(dnsTcpSock); dnsTcpSock = -1; return;
  }
  startPsTask(dnsTcpTask, "dnstcp", 8192, 2);
  logMsg("DNS over TCP ready");
}

static bool dnsStart() {
  dnsSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  upSock  = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (dnsSock < 0 || upSock < 0) { logMsg("DNS: socket creation failed"); return false; }
  struct sockaddr_in a; memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr.s_addr = (uint32_t)apIp();   // AP side only, never the upstream LAN
  if (bind(dnsSock, (struct sockaddr*)&a, sizeof(a)) < 0) { logMsg("DNS: cannot bind port 53"); return false; }
  up1 = inet_addr(cfg.dns1.c_str()); up2 = inet_addr(cfg.dns2.c_str());
  startPsTask(dnsTask, "dns", 8192, 2);
  dnsTcpStart();
  dnsRunning = true;
  logMsg("DNS ad blocker running on " + apIp().toString());
  return true;
}

static void adblockInit() {
  blMtx = xSemaphoreCreateMutex();
  resMtx = xSemaphoreCreateMutex();
  if (setupMode) { dnsStart(); return; }                             // portal DNS only, nothing else is touched before setup
  if (!cfg.adblock) return;
  blPoolInit();
  allowParse(cfg.allow);
  recordsParse(cfg.records);
  cryptoInit();
  blFsOk = fsMount();
  if (blFsOk) { LittleFS.remove("/bl.tmp"); LittleFS.remove("/dns.tmp"); }                // leftovers of an interrupted save
  if (blFsOk && keyFresh) { LittleFS.remove("/bl.bin"); LittleFS.remove("/dns.bin"); }   // files of an older key are unreadable anyway
  if (blFsOk) logMsg(String("Flash volume: ") + LittleFS.totalBytes() / 1024 + " KB (" + (fsClaimed ? "claimed unallocated flash" : "partition table volume") + ")");
  else logMsg("No flash volume: blocklist and DNS cache will not survive a reboot");
  if (lastResetNote.length()) logMsg(lastResetNote);
  if (psramFound()) logMsg(String("PSRAM free: ") + ESP.getFreePsram() / 1024 + " KB");
  else logMsg("No PSRAM detected: only a small blocklist fits in internal RAM");
  cacheInit();                                                       // before the blocklist so its budget accounts for the cache
  cacheLoad();
  blLoadFlash();                                                       // the saved list goes back into PSRAM
  if (cfg.qlog) qlogInit();
  dnsStart();
}

// ------------------------------------------------------------------ web security
static bool fromAp() { return server.client().localIP() == apIp(); }

static String cookieSid() {
  String c = server.header("Cookie");
  int i = c.indexOf("sid=");
  if (i < 0) return "";
  int e = c.indexOf(';', i);
  return c.substring(i + 4, e < 0 ? c.length() : e);
}
static bool authed(bool touch = true) {
  if (!sid.length()) return false;
  if (millis() - sessLast > SESSION_MS) { sid = ""; csrf = ""; return false; }
  if (!ctEq(cookieSid(), sid)) return false;
  if ((uint32_t)server.client().remoteIP() != sessIp) return false;
  if (touch) sessLast = millis();          // dashboard polling must NOT keep the session alive
  return true;
}
static bool csrfOk() { return server.hasArg("csrf") && ctEq(server.arg("csrf"), csrf); }

static String srcHost(const String& u) {
  if (!u.startsWith("https://")) return "";
  int e = u.indexOf('/', 8);
  if (e < 0) e = u.length();
  String h = u.substring(8, e);
  h.toLowerCase();
  return h;
}
#define DEFAULT_SRC "https://raw.githubusercontent.com/sjhgvr/oisd/refs/heads/main/oisd_big.txt"
static String withDefaultSrc(const String& s) {                         // OISD big is the fixed first source: it is always there
  String d = String(DEFAULT_SRC) + "\n", o = d;
  int i = 0, L = s.length(), n = 1;
  while (i < L) {
    int j = s.indexOf('\n', i);
    if (j < 0) j = L;
    String t = s.substring(i, j); i = j + 1; t.trim();
    if (!t.length() || t == DEFAULT_SRC || n >= 8) continue;
    o += t; o += '\n'; n++;
  }
  return o;
}
static bool validSrcUrl(const String& u) {                              // https only, plain host name, no odd characters
  if (u.length() < 12 || u.length() > 200 || !u.startsWith("https://")) return false;
  for (size_t i = 0; i < u.length(); i++) {
    char c = u[i];
    if (c <= ' ' || c >= 127 || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\' || c == ';') return false;
  }
  String h = srcHost(u);
  if (h.length() < 4 || h.indexOf('.') < 1) return false;
  for (size_t i = 0; i < h.length(); i++) {
    char c = h[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) return false;
  }
  return true;
}
static String cspConnect() {                                            // the page may only talk to this router and to the configured list hosts
  String c = "'self'", seen = " ";
  if (!cfg.adblock) return c;
  int i = 0, L = cfg.sources.length();
  while (i < L) {
    int j = cfg.sources.indexOf('\n', i);
    if (j < 0) j = L;
    String h = srcHost(cfg.sources.substring(i, j));
    i = j + 1;
    if (h.length() && seen.indexOf(" " + h + " ") < 0) { c += " https://" + h; seen += h + " "; }
  }
  return c;
}

static void secHeaders() {
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("X-Frame-Options", "DENY");
  server.sendHeader("X-Content-Type-Options", "nosniff");
  server.sendHeader("Referrer-Policy", "no-referrer");
  server.sendHeader("Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-" + curNonce +
    "'; img-src 'self'; connect-src " + cspConnect() + "; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
}
static void setupPage();
static bool gate() {                        // AP-side only; fresh CSP nonce per request
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return false; }
  curNonce = randHex(8);
  if (setupMode) { setupPage(); return false; }       // before setup every URL shows the setup page (captive portal)
  return true;
}
static void redirect(const char* to) { secHeaders(); server.sendHeader("Location", to); server.send(303); }

// ------------------------------------------------------------------ page assets
static const char CSS[] PROGMEM = R"=====(
:root{--bg:#0b0f17;--card:#131a26;--card2:#182131;--bd:#243049;--tx:#e6edf7;--mut:#8a97ad;--ac:#38bdf8;--ac2:#a78bfa;--ok:#34d399;--wn:#fbbf24;--er:#f87171;--ul:#fb923c}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--tx);min-height:100vh;
background:radial-gradient(1100px 600px at 8% -10%,#16223a 0,transparent 60%),radial-gradient(900px 500px at 100% 0,#241a3d 0,transparent 55%),var(--bg)}
.wrap{max-width:980px;margin:0 auto;padding:18px 14px 60px}
header{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:6px}
h1{font-size:1.4em;margin:0;background:linear-gradient(90deg,var(--ac),var(--ac2));-webkit-background-clip:text;background-clip:text;color:transparent}
.pill{display:inline-flex;align-items:center;gap:7px;padding:3px 11px;border:1px solid var(--bd);border-radius:99px;color:var(--mut);font-size:.8em}
.dot{width:8px;height:8px;border-radius:50%;background:var(--er)}.dot.on{background:var(--ok);box-shadow:0 0 8px var(--ok)}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));margin:12px 0}
.g2{grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}
.card{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--bd);border-radius:14px;padding:14px;box-shadow:0 6px 26px #0007}
.card h3{margin:0 0 8px;font-size:.74em;letter-spacing:.1em;text-transform:uppercase;color:var(--mut);font-weight:600}
.big{font-size:1.55em;font-weight:700;line-height:1.2;word-break:break-word}.sm{color:var(--mut);font-size:.85em}
.dl{color:var(--ac)}.ul{color:var(--ul)}.ok{color:var(--ok)}.w{color:var(--er)}.wn{color:var(--wn)}
canvas{width:100%;height:150px;display:block}
.con{background:#080c13;color:#9ef0c0;font:12px ui-monospace,Consolas,monospace;padding:10px;border-radius:8px;height:210px;overflow:auto;white-space:pre-wrap;margin:0 0 8px;border:1px solid var(--bd)}
.bars{display:inline-flex;gap:3px;align-items:flex-end;height:28px;vertical-align:middle}.bars i{width:7px;background:#2a374f;border-radius:2px}.bars i.on{background:var(--ok)}
table{width:100%;border-collapse:collapse}td,th{padding:5px 4px;text-align:left;border-bottom:1px solid var(--bd);font-size:.9em}th{color:var(--mut);font-weight:600}
.kv{display:grid;grid-template-columns:auto 1fr;gap:3px 14px;font-size:.92em}.kv span:nth-child(odd){color:var(--mut)}.kv span:nth-child(even){text-align:right;word-break:break-all}
.legend{display:flex;gap:14px;font-size:.8em;color:var(--mut);margin-top:6px}
label{display:block;margin:.7em 0;font-size:.9em;color:var(--mut)}
label.ck{display:flex;gap:8px;align-items:center;color:var(--tx)}
input:not([type=checkbox]),select,textarea{width:100%;padding:.55em .7em;margin-top:.25em;background:#0e1522;border:1px solid var(--bd);color:var(--tx);border-radius:8px;font:inherit}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--ac);box-shadow:0 0 0 3px #38bdf833}
button{background:linear-gradient(90deg,#0ea5e9,#6366f1);color:#fff;border:0;padding:.65em 1.2em;border-radius:8px;cursor:pointer;font-weight:600;font:inherit;font-weight:600}
button:hover{filter:brightness(1.12)}button.sec{background:#243049}button.dg{background:#b91c1c}button.wide{width:100%;margin-top:.6em}
details{border:1px solid var(--bd);border-radius:12px;padding:2px 14px;margin:10px 0;background:#0f1522}
summary{cursor:pointer;padding:10px 0;font-weight:600;color:var(--ac)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.hidden{display:none}
.banner{border-color:var(--wn);background:#2a2208}
pre{margin:0;max-height:200px;overflow:auto;font:12px/1.5 ui-monospace,Consolas,monospace;color:#7ee7c7;white-space:pre-wrap}
html{scroll-behavior:smooth}
.top{position:sticky;top:0;z-index:20;margin:-18px -14px 12px;padding:10px 14px;background:rgba(11,15,23,.78);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border-bottom:1px solid var(--bd)}
.brand{display:flex;align-items:center;gap:10px;text-decoration:none;color:inherit}
.brand img{filter:drop-shadow(0 0 8px #38bdf855)}.brand h1{font-size:1.25em;line-height:1.1}.brand .sm{font-size:.75em}
nav{display:flex;gap:2px;flex-wrap:wrap}
nav a{color:var(--mut);text-decoration:none;padding:5px 12px;border-radius:99px;font-size:.88em;font-weight:600;transition:background .15s,color .15s}
nav a:hover{color:var(--tx);background:var(--card2)}
h2.sec{display:flex;align-items:center;gap:10px;margin:28px 0 2px;font-size:.78em;letter-spacing:.16em;text-transform:uppercase;color:var(--mut);scroll-margin-top:84px}
h2.sec::before{content:"";width:8px;height:8px;border-radius:2px;background:linear-gradient(135deg,var(--ac),var(--ac2))}
h2.sec::after{content:"";flex:1;height:1px;background:linear-gradient(90deg,var(--bd),transparent)}
.card{transition:border-color .2s}.card:hover{border-color:#31436a}
.grid>.card .big{letter-spacing:-.01em}
tbody tr:hover td{background:#ffffff08}
.act{white-space:nowrap}.mini{padding:.25em .65em;font-size:.85em;margin:0 .3em .3em 0}
a.btn{display:inline-block;background:linear-gradient(90deg,#0ea5e9,#6366f1);color:#fff;text-decoration:none;padding:.65em 1.2em;border-radius:8px;font-weight:600}
a.btn:hover{filter:brightness(1.12)}
summary{list-style:none}summary::-webkit-details-marker{display:none}
summary::before{content:"\25B8";display:inline-block;margin-right:8px;transition:transform .2s}
details[open]>summary::before{transform:rotate(90deg)}details[open]>summary{border-bottom:1px solid var(--bd);margin-bottom:6px}
#cvQr{image-rendering:pixelated}
@media(max-width:700px){.top{position:static;margin:-18px -14px 12px}nav{order:3;width:100%;overflow-x:auto;flex-wrap:nowrap}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
)=====";

static const char JS[] PROGMEM = R"=====(
const $=id=>document.getElementById(id);
const fb=n=>{const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return (i?n.toFixed(n<10?2:1):n.toFixed(0))+' '+u[i]};
const fr=n=>{const b=n*8;if(b>=1e6)return (b/1e6).toFixed(2)+' Mbit/s';if(b>=1e3)return (b/1e3).toFixed(1)+' kbit/s';return b.toFixed(0)+' bit/s'};
const ft=s=>{const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return (d?d+'d ':'')+(h||d?h+'h ':'')+m+'m'};
const set=(id,v)=>{const e=$(id);if(e)e.textContent=v};
function draw(dl,ul){const c=$('cv'),r=devicePixelRatio||1,w=c.clientWidth,h=c.clientHeight;c.width=w*r;c.height=h*r;
const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,h);
const mx=Math.max(12500,...dl,...ul)*1.15;
x.strokeStyle='#243049';x.lineWidth=1;for(let i=1;i<4;i++){const y=h*i/4;x.beginPath();x.moveTo(0,y);x.lineTo(w,y);x.stroke()}
const line=(a,col)=>{const g=x.createLinearGradient(0,0,0,h);g.addColorStop(0,col+'66');g.addColorStop(1,col+'00');
x.beginPath();a.forEach((v,i)=>{const px=i*w/(a.length-1),py=h-v/mx*h;i?x.lineTo(px,py):x.moveTo(px,py)});
x.strokeStyle=col;x.lineWidth=2;x.stroke();x.lineTo(w,h);x.lineTo(0,h);x.closePath();x.fillStyle=g;x.fill()};
line(dl,'#38bdf8');line(ul,'#fb923c');x.fillStyle='#8a97ad';x.font='11px system-ui';x.fillText(fr(mx)+' scale',6,13)}
function drawCpu(c0,c1){const c=$('cvCpu'),r=devicePixelRatio||1,w=c.clientWidth,h=c.clientHeight;c.width=w*r;c.height=h*r;
const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,h);
x.strokeStyle='#243049';x.lineWidth=1;for(let i=1;i<4;i++){const y=h*i/4;x.beginPath();x.moveTo(0,y);x.lineTo(w,y);x.stroke()}
const line=(a,col)=>{x.beginPath();a.forEach((v,i)=>{const px=i*w/(a.length-1),py=h-v/100*h;i?x.lineTo(px,py):x.moveTo(px,py)});
x.strokeStyle=col;x.lineWidth=2;x.stroke()};
line(c0,'#34d399');line(c1,'#a78bfa');x.fillStyle='#8a97ad';x.font='11px system-ui';x.fillText('100% max',6,13)}
function render(s){
set('t-up',s.up?'Online':'Offline');$('t-up').className='big '+(s.up?'ok':'w');
set('t-ip',s.up?s.ip:(s.cfg?'reconnecting...':'no upstream set'));
set('t-dl',fr(s.dl));set('t-ul',fr(s.ul));set('t-cl',s.cl.length+' / '+s.max);set('t-upt',ft(s.upt));
const q=s.up?Math.max(0,Math.min(100,2*(s.rssi+100))):0;
const nb=!s.up?0:s.rssi>=-55?5:s.rssi>=-65?4:s.rssi>=-72?3:s.rssi>=-80?2:1;
document.querySelectorAll('#sgb i').forEach((e,i)=>e.className=i<nb?'on':'');
set('sg-dbm',s.up?s.rssi+' dBm':'—');set('sg-q',s.up?q+'% ':'');
set('sg-l',!s.up?'no link':q>=75?'Excellent':q>=55?'Good':q>=35?'Fair':'Weak');
set('k-ssid',s.up?s.ssid:'—');set('k-bssid',s.up?s.bssid:'—');set('k-ch',s.ch);set('k-sec',s.up?s.sec:'—');
set('k-phy',s.up?s.phy:'—');curCh=s.ch;set('k-bw',s.bw||'—');set('k-txp',s.txp.toFixed(1)+' dBm');set('k-gw',s.up?s.gw:'—');
set('s-dl',fb(s.sd));set('s-ul',fb(s.su));set('l-dl',fb(s.ld));set('l-ul',fb(s.lu));
set('p-dl',s.pd.toLocaleString());set('p-ul',s.pu.toLocaleString());
set('y-heap',(s.heap)+' KB (min '+s.minheap+' KB)');set('y-psram',s.psram?s.psram+' KB free':'none');
set('y-temp',s.temp.toFixed(1)+' °C');set('y-cpu',s.cpu+' MHz');set('y-nat',s.nat?'active':'inactive');
set('c0v',(s.c0||0)+'%');set('c1v',(s.c1||0)+'%');
const tb=$('clt');tb.textContent='';
s.cl.forEach(c=>{const tr=document.createElement('tr');
const nm=document.createElement('td');nm.textContent=devLabel(c);const d2=document.createElement('div');d2.className='sm';d2.textContent=[devSub(c),c.mac].filter(Boolean).join(' · ');nm.append(d2);
const ip=document.createElement('td');ip.textContent=(c.ip||'-')+(c.st?' (fixed)':'');
const us=document.createElement('td');us.style.whiteSpace='nowrap';us.style.fontSize='.85em';const a1=document.createElement('span');a1.className='dl';a1.textContent='↓ '+fb(c.rx||0);const a2=document.createElement('span');a2.className='ul';a2.textContent='↑ '+fb(c.tx||0);us.append(a1,document.createElement('br'),a2);
const sg=document.createElement('td');sg.textContent=c.rssi+' dBm';
const ac=document.createElement('td');ac.className='act';
mkBtn(ac,'Rename',()=>renameDev(c.mac,c.nk||c.name||''));
mkBtn(ac,c.st?'Unfix':'Fix IP',()=>fixIp(c.mac,c.nk||c.name||TL[c.t]||'',!!c.st));
mkBtn(ac,'Block',()=>blockMac(c.mac,c.nk||c.name));
tr.append(nm,ip,us,sg,ac);tb.append(tr)});
if(!s.cl.length){const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=5;td.className='sm';td.textContent='No clients connected';tr.append(td);tb.append(tr)}
set('y-vpn',s.vpn);topSet(s);
set('log',s.log.slice().reverse().join('\n'));
if(s.ab&&s.ab.on){const a=s.ab;set('ab-q',a.q.toLocaleString());set('ab-b',a.bk.toLocaleString());
set('ab-p',a.q?(a.bk*100/a.q).toFixed(1)+'%':'-');
set('ab-n',a.n.toLocaleString()+(a.loading?' (loading)':a.tr?(a.fcap?' (list cut: flash volume full)':' (list cut: staging memory full'+(a.cap?', room for about '+a.cap.toLocaleString():'')+')'):''));
set('ab-m',a.md==='tab'?fb(a.mem)+' hash table in '+(a.ps?'PSRAM':'internal RAM')+(a.flb?', plus an encrypted copy in flash ('+fb(a.flb)+')':''):'-');
set('ab-lk',a.md==='tab'?'48-bit hash table in memory: every lookup is a binary search, no flash reads':'-');
set('ab-s',a.raw?((1-a.blob/a.raw)*100).toFixed(1)+'% smaller than plain text':'-');
set('ab-w',a.sv?'stored encrypted in flash (AES-256)':(a.why?'NOT in flash: '+a.why:(a.fs?'not saved yet':'no flash volume')));
set('ab-t',a.to);set('ab-run',a.run?'running':'NOT running');
set('ab-life',a.lq.toLocaleString()+' queries, '+a.lb.toLocaleString()+' blocked');
set('ab-fs',a.fsT?fb(a.fsU)+' of '+fb(a.fsT)+(a.fsC?' (claimed unallocated flash)':''):'none');
set('ab-cache',a.cn.toLocaleString()+' records, '+a.ch.toLocaleString()+' hits'+(a.cs?', '+a.cs.toLocaleString()+' served stale':''));
set('pzSt',a.pz?'Blocking paused, '+Math.ceil(a.pz/60)+' min left':'');
set('ab-lat',a.lat?a.lat+' ms (average)':'-');window.srcList=a.src;
set('ab-upd',a.ts?new Date(a.ts*1000).toLocaleString()+' ('+Math.floor((Date.now()/1000-a.ts)/86400)+' days ago)':'never');
set('ab-src',a.src.map((u,i)=>u.replace(/^https:\/\//,'')+(a.sst[i]?'  -  '+a.sst[i]:'')).join('\n'));
if(!window.autoDone&&a.auto&&a.src.length&&(!a.ts||Date.now()/1000-a.ts>a.auto*86400)){window.autoDone=true;setTimeout(()=>updateAll(true),3000)}
const cb=$('ab-c');if(cb){cb.textContent='';a.clients.forEach(c=>{const tr=document.createElement('tr');
[c.ip,c.q.toLocaleString(),c.b.toLocaleString()].forEach(v=>{const td=document.createElement('td');td.textContent=v;tr.append(td)});cb.append(tr)})}
const rr=$('ab-r');if(rr){rr.textContent='';a.recent.forEach(d=>{const sp=document.createElement('span');sp.textContent=d;sp.style.cssText='cursor:pointer;display:block';
sp.title='Tap to add to the allowlist';sp.addEventListener('click',()=>{const t=document.querySelector('[name=allow]');if(t)t.value=(t.value?t.value+'\n':'')+d});rr.append(sp)})}}
draw(s.hdl,s.hul);drawCpu(s.hc0||[],s.hc1||[])}
let stop=false;
async function tick(){if(stop||document.hidden)return;
try{const r=await fetch('/api/stats',{cache:'no-store',credentials:'same-origin'});
if(r.status!==200){stop=true;set('pill','Session ended - reload');$('dot').className='dot';return}
render(await r.json());$('dot').className='dot on';set('pill','Live')}
catch(e){$('dot').className='dot';set('pill','Connection lost')}}
document.querySelectorAll('form[data-confirm]').forEach(f=>f.addEventListener('submit',e=>{if(!confirm(f.dataset.confirm))e.preventDefault()}));
const csrf=$('cfgdata').dataset.csrf;
let curCh=0;
function chart(list){const c=$('chu'),r=devicePixelRatio||1,w=c.clientWidth,h=c.clientHeight;c.width=w*r;c.height=h*r;
const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,h);const sc=Array(14).fill(0),n=Array(14).fill(0);
const own=(document.querySelector('[name=ap_ssid]')||{}).value;
list.forEach(a=>{if(a.ch<1||a.ch>13||(own&&a.ssid===own))return;n[a.ch]++;const wt=Math.pow(Math.max(0,Math.min(1,(a.rssi+95)/65)),2);
for(let k=1;k<=13;k++){const d=Math.abs(k-a.ch);if(d<5)sc[k]+=wt*(1-d/5)}});
const mx=Math.max(1.6,...sc.slice(1)),bw=w/13;x.font='10px system-ui';
for(let i=1;i<=13;i++){const bh=(h-24)*sc[i]/mx,col=sc[i]<.6?'#34d399':sc[i]<1.6?'#fbbf24':'#f87171';
x.fillStyle=sc[i]?col:'#243049';x.fillRect((i-1)*bw+3,h-14-bh,bw-6,Math.max(bh,2));
if(i===curCh){x.strokeStyle='#e6edf7';x.lineWidth=1.5;x.strokeRect((i-1)*bw+2,2,bw-4,h-16)}
x.fillStyle='#8a97ad';x.fillText(i,(i-1)*bw+bw/2-3,h-3);if(n[i])x.fillText(n[i],(i-1)*bw+bw/2-3,Math.max(10,h-17-bh))}
let best=1;[1,6,11].forEach(k=>{if(sc[k]<sc[best])best=k});
const lab=v=>v<.6?'clear':v<1.6?'moderate':'busy';
let t='Bars: interference per channel, counting neighbouring channels and signal strength (green clear, amber moderate, red busy; the number above is the networks on that channel).';
if(curCh>=1&&curCh<=13)t='Your channel '+curCh+': '+lab(sc[curCh])+' (score '+sc[curCh].toFixed(1)+'). Least crowded of 1/6/11: channel '+best+' (score '+sc[best].toFixed(1)+'). '+(best!==curCh&&sc[best]+.4<sc[curCh]?'As a repeater this router follows your upstream router’s channel, so change the channel there to '+best+' to gain speed. ':'')+t;
set('rfSum',t)}
function showScan(list){list.sort((a,b)=>b.rssi-a.rssi);const t=$('scanT');t.textContent='';
list.forEach(a=>{const tr=document.createElement('tr');tr.style.cursor='pointer';
[a.ssid||'(hidden)',a.ch,a.rssi+' dBm',a.sec].forEach(v=>{const td=document.createElement('td');td.textContent=v;tr.append(td)});
tr.addEventListener('click',()=>{document.querySelector('[name=sta_ssid]').value=a.ssid;$('dWan').open=true;$('dWan').scrollIntoView({behavior:'smooth'})});t.append(tr)});chart(list)}
async function scan(){const b=$('scanBtn');b.disabled=true;set('scanSt','Scanning...');
try{await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'csrf='+csrf,credentials:'same-origin'});
for(let i=0;i<30;i++){await new Promise(r=>setTimeout(r,1000));const r=await fetch('/api/scan',{cache:'no-store',credentials:'same-origin'});
if(r.status!==200)break;const s=await r.json();if(s.state==='done'){showScan(s.list);set('scanSt',s.list.length+' networks');b.disabled=false;return}if(s.state==='idle')break}
set('scanSt','Scan failed')}catch(e){set('scanSt','Scan failed')}b.disabled=false}
$('scanBtn').addEventListener('click',scan);
$('spBtn').addEventListener('click',async()=>{const b=$('spBtn');b.disabled=true;set('spRes','Testing...');set('spSub','');
try{const t0=performance.now();const r=await fetch('/api/speed',{cache:'no-store',credentials:'same-origin'});if(r.status!==200)throw 0;
const rd=r.body.getReader();let n=0;for(;;){const o=await rd.read();if(o.done)break;n+=o.value.length;set('spSub',fb(n)+' received')}
const dt=(performance.now()-t0)/1000;set('spRes',(n*8/dt/1e6).toFixed(1)+' Mbit/s');set('spSub',fb(n)+' in '+dt.toFixed(1)+' s')}
catch(e){set('spRes','Failed')}b.disabled=false});
async function blPost(p,b){const r=await fetch(p+(p.includes('?')?'&':'?')+'csrf='+encodeURIComponent(csrf),{method:'POST',headers:{'Content-Type':'text/plain'},body:b||'',credentials:'same-origin'});
if(!r.ok){let m='';try{m=(await r.json()).err||''}catch(e){}throw new Error(m||(p+' '+r.status))}return r.json()}
async function blSend(text){set('blSt','Preparing...');await blPost('/api/bl/begin');let i=0;const N=24000;
while(i<text.length){let e=Math.min(text.length,i+N);if(e<text.length){const nl=text.lastIndexOf('\n',e);if(nl>i)e=nl+1}
await blChunk(text.slice(i,e));i=e;set('blSt','Uploading '+Math.round(i*100/text.length)+'%')}
set('blSt','Sorting...');const r=await blPost('/api/bl/end');set('blSt','Done: '+r.count.toLocaleString()+' domains')}
function blBtn(id,fn){const b=$(id);if(!b)return;b.addEventListener('click',async()=>{b.disabled=true;try{await fn()}catch(e){set('blSt','Failed: '+(e.message||e))}b.disabled=false})}
let blBusy=false;
async function blChunk(t){for(let k=0;;k++){try{return await blPost('/api/bl/chunk',t)}catch(e){if(k>=15||!/memory/.test(e.message||''))throw e;await new Promise(r=>setTimeout(r,400))}}}
async function pushText(text,prog){let i=0,cnt=0;const N=24000;
while(i<text.length){let e=Math.min(text.length,i+N);if(e<text.length){const nl=text.lastIndexOf('\n',e);if(nl>i)e=nl+1}
const r=await blChunk(text.slice(i,e));cnt=r.count;i=e;prog(i/text.length)}return cnt}
async function updateAll(auto){
if(blBusy)return;const urls=window.srcList||[];if(!urls.length){set('blSt','No sources configured');return}
blBusy=true;let began=false;
try{const texts=[],bad=[];
for(let i=0;i<urls.length;i++){set('blSt',(auto?'Auto-update: ':'')+'downloading '+(i+1)+'/'+urls.length+'...');
try{const r=await fetch(urls[i],{credentials:'omit'});if(!r.ok)throw new Error('HTTP '+r.status);texts.push(await r.text())}
catch(e){texts.push(null);bad.push('#'+(i+1)+' '+(e.message||'download failed'))}}
if(bad.length)throw new Error('update cancelled, list unchanged ('+bad.join('; ')+')');
await blPost('/api/bl/begin');began=true;const stat=[];let pc=0,pp=0,pt=false;
for(let i=0;i<texts.length;i++){await pushText(texts[i],p=>set('blSt','Uploading '+(i+1)+'/'+texts.length+' '+Math.round(p*100)+'%'));
set('blSt','Merging '+(i+1)+'/'+texts.length+'...');const m=await blPost('/api/bl/mark');
const parsed=m.parsed-pp,added=m.count-pc;
stat.push(parsed?parsed.toLocaleString()+' domains, '+added.toLocaleString()+' new'+(m.trunc&&!pt?(m.fl?' (flash volume full: list cut)':' (staging memory full: list cut, '+(m.cap?'room for about '+m.cap.toLocaleString()+' domains':'')+')'):''):'0 usable lines (unsupported format, or not a list?)');
pc=m.count;pp=m.parsed;pt=!!m.trunc}
set('blSt','Sorting...');const r=await blPost('/api/bl/end?ts='+Math.floor(Date.now()/1000),stat.join('\n'));began=false;
set('blSt','Done: '+r.count.toLocaleString()+' domains from '+urls.length+' list(s). Saving to flash in the background (about a minute)')}
catch(e){if(began){try{await blPost('/api/bl/abort')}catch(_){}}set('blSt','Failed: '+(e.message||e))}
blBusy=false}
const HZ='hagezi/dns-blocklists/main/adblock/';
// name, path on raw.githubusercontent.com, size, what it is for, level (1: only one of these at a time, they contain each other)
const SG=[['Ads and trackers',[['OISD Big','sjhgvr/oisd/main/oisd_big.txt','219k','Ads, trackers, malware; made to avoid breaking sites. Always included'],
['Hagezi Light',HZ+'light.txt','101k','Mild',1],['Hagezi Normal',HZ+'multi.txt','196k','Balanced',1],['Hagezi Pro',HZ+'pro.txt','240k','Stricter',1],
['Hagezi Pro++',HZ+'pro.plus.txt','280k','Strict, may break a site now and then',1],['Hagezi Ultimate',HZ+'ultimate.txt','305k','Very strict, expect to allow some sites by hand',1],
['AdGuard DNS','AdguardTeam/AdGuardSDNSFilter/gh-pages/Filters/filter.txt','209k','General ad and tracker list by AdGuard'],['StevenBlack','StevenBlack/hosts/master/hosts','86k','Classic hosts list: ads and malware']]],
['Security',[['Hagezi Threats Mini',HZ+'tif.mini.txt','131k','Malware, phishing and scams, most active domains',2],['Hagezi Threats Medium',HZ+'tif.medium.txt','260k','Malware, phishing and scams, more complete',2],
['Hagezi Fake shops',HZ+'fake.txt','10k','Fake shops and scam sites'],['Hagezi Pop-ups',HZ+'popupads.txt','74k','Pop-up advertising']]],
['Devices and privacy',[['Windows / Office',HZ+'native.winoffice.txt','399','Microsoft telemetry'],['Samsung TV',HZ+'native.samsung.txt','194','Samsung ads and telemetry'],['LG TV',HZ+'native.lgwebos.txt','463','LG webOS ads and telemetry'],
['Amazon',HZ+'native.amazon.txt','374','Fire TV and Alexa telemetry'],['TikTok',HZ+'native.tiktok.txt','540','TikTok tracking'],['Bypass via DoH',HZ+'doh.txt','4k','Encrypted DNS servers that devices use to get around this blocker']]],
['Filters',[['Adult content','sjhgvr/oisd/main/oisd_nsfw.txt','505k','OISD NSFW: pornography and other adult sites'],['Gambling',HZ+'gambling.txt','751k','Gambling sites. Very large: check that the list still fits']]]];
(()=>{const ta=document.querySelector('textarea[name=sources]'),box=$('sugg');if(!ta||!box)return;
const RAW='https://raw.githubusercontent.com/',norm=u=>u.trim().replace('/refs/heads/','/'),lines=()=>ta.value.split('\n').map(x=>x.trim()).filter(Boolean),chips=[];
const note=document.createElement('p');note.className='sm';
const say=t=>{note.textContent=t};
const mark=()=>{const have=lines().map(norm);chips.forEach(c=>{const on=have.includes(RAW+c.p);c.b.style.borderColor=on?'var(--ok)':'var(--bd)';c.b.style.color=on?'var(--ok)':'';c.b.firstChild.textContent=on?'\u2713 ':'+ ';c.b.setAttribute('aria-pressed',on)})};
SG.forEach(g=>{const h=document.createElement('div');h.className='sm';h.style.margin='8px 0 4px';h.textContent=g[0];const r=document.createElement('div');r.className='row';
g[1].forEach(x=>{const b=document.createElement('button');b.type='button';b.className='sec';b.title=x[3];b.style.cssText='padding:.35em .8em;border:1px solid var(--bd);border-radius:99px;font-size:.85em;font-weight:500';
b.append(document.createElement('span'),x[0]+' ');const n=document.createElement('small');n.textContent=x[2];n.style.opacity='.65';b.append(n);const c={p:x[1],b:b,lv:x[4]||0};chips.push(c);
b.addEventListener('click',()=>{const u=RAW+x[1];let l=lines(),t;
if(l.some(y=>norm(y)===u)){if(x[1]===SG[0][1][0][1]){say('OISD Big is the fixed first list and stays in.');return}l=l.filter(y=>norm(y)!==u);t=x[0]+' removed.'}
else{let out='';if(c.lv){const o=chips.filter(k=>k.lv===c.lv&&k!==c).map(k=>RAW+k.p),m=l.filter(y=>!o.includes(norm(y)));if(m.length<l.length)out=' It replaces the other list of this series, because they contain each other.';l=m}
if(l.length>=8){say('There is room for 8 lists. Remove one first.');return}l.push(u);t=x[0]+' added: '+x[3]+'.'+out}
ta.value=l.join('\n')+'\n';say(t+' Press "Save sources", then "Update all lists now".');mark()});r.append(b)});box.append(h,r)});
box.append(note);say('Tap a list to add it, tap again to remove it. The number is its size in domains.');ta.addEventListener('input',mark);mark()})();
blBtn('blAll',async()=>{await updateAll(false)});
blBtn('blFileBtn',async()=>{const f=$('blFile').files[0];if(!f)throw new Error('choose a file first');
try{await blSend(await f.text())}catch(e){try{await blPost('/api/bl/abort')}catch(_){}throw e}});
blBtn('blClear',async()=>{await blPost('/api/bl/clear');set('blSt','List cleared')});
blBtn('pz5',async()=>{await blPost('/api/bl/pause?min=5')});blBtn('pz30',async()=>{await blPost('/api/bl/pause?min=30')});blBtn('pzoff',async()=>{await blPost('/api/bl/pause?min=0')});
async function blockMac(mac,name){
if(!confirm('Block '+(name||mac)+'? The device is disconnected and cannot rejoin.'))return;
try{const r=await fetch('/api/mac?mac='+encodeURIComponent(mac)+'&name='+encodeURIComponent(name||'')+'&csrf='+encodeURIComponent(csrf),{method:'POST',credentials:'same-origin'});
const j=await r.json();if(!r.ok||!j.ok)throw new Error(j.err||('error '+r.status));alert('Blocked. You can change the list under Device access.')}
catch(e){alert('Failed: '+(e.message||e))}}
const TL=['','Android','Windows PC','Linux device','ESP device'];
function devLabel(c){return c.nk||c.name||TL[c.t]||(c.pm?'Phone/tablet':'Unknown device')}
function mkBtn(p,l,f){const b=document.createElement('button');b.textContent=l;b.className='sec mini';b.addEventListener('click',f);p.append(b)}
function devSub(c){const p=[];if(c.nk&&c.name)p.push(c.name);if((c.nk||c.name)&&TL[c.t])p.push(TL[c.t]);if(c.pm)p.push('private MAC');if(!c.nk&&!c.name)p.push('…'+c.mac.slice(-8));return p.join(' · ')}
async function loadKnown(){try{const r=await fetch('/api/known',{cache:'no-store',credentials:'same-origin'});if(r.status!==200)return;const j=await r.json();const t=$('knT');t.textContent='';
j.list.sort((a,b)=>b.on-a.on);j.list.forEach(c=>{const tr=document.createElement('tr');const n=document.createElement('td');n.textContent=devLabel(c);const sb=devSub(c);if(sb){const d=document.createElement('div');d.className='sm';d.textContent=sb;n.append(d)}
const ip=document.createElement('td');ip.textContent=(c.ip||'-')+(c.st?' (fixed)':'');const mc=document.createElement('td');mc.textContent=c.mac;mc.style.fontSize='.8em';
const so=document.createElement('td');so.textContent=c.on?'online':'offline';so.className=c.on?'ok':'sm';
const ac=document.createElement('td');ac.className='act';mkBtn(ac,'Rename',()=>renameDev(c.mac,c.nk||c.name||''));mkBtn(ac,c.st?'Unfix':'Fix IP',()=>fixIp(c.mac,c.nk||c.name||TL[c.t]||'',!!c.st));
tr.append(n,ip,mc,so,ac);t.append(tr)});if(!j.list.length){const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=5;td.className='sm';td.textContent='No devices seen yet';tr.append(td);t.append(tr)}}catch(e){}}
if($('knd'))$('knd').addEventListener('toggle',()=>{if($('knd').open)loadKnown()});
const conH=[];let conI=0;
async function conRun(){const i=$('conIn'),o=$('conOut'),v=i.value.trim();if(!v)return;conH.push(v);conI=conH.length;i.value='';o.textContent+='\n> '+v+'\n';
try{const r=await fetch('/api/cli',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'cmd='+encodeURIComponent(v)+'&csrf='+encodeURIComponent(csrf),credentials:'same-origin'});
const j=await r.json();o.textContent+=(j.out||(r.ok?'':'error '+r.status))+'\n'}catch(e){o.textContent+='no answer (rebooting?)\n'}o.scrollTop=o.scrollHeight}
if($('conIn')){$('conGo').addEventListener('click',conRun);$('conIn').addEventListener('keydown',e=>{if(e.key==='Enter')conRun();else if(e.key==='ArrowUp'&&conI>0){conI--;e.target.value=conH[conI];e.preventDefault()}else if(e.key==='ArrowDown'){conI=Math.min(conH.length,conI+1);e.target.value=conH[conI]||'';e.preventDefault()}})}
async function fixIp(mac,name,isFixed){
if(!confirm(isFixed?('Give '+(name||mac)+' a dynamic address again?'):('Always give '+(name||mac)+' the same IP address? The device reconnects once.')))return;
try{const r=await fetch('/api/static?mac='+encodeURIComponent(mac)+'&name='+encodeURIComponent(name||'')+(isFixed?'&del=1':'')+'&csrf='+encodeURIComponent(csrf),{method:'POST',credentials:'same-origin'});
const j=await r.json();if(!r.ok||!j.ok)throw new Error(j.err||('error '+r.status));alert(isFixed?'Released. The device gets a dynamic address at its next reconnect.':'Fixed address: '+j.ip+'. You can change it under Static DHCP.');if($('knd')&&$('knd').open)loadKnown()}
catch(e){alert('Failed: '+(e.message||e))}}
let topD={cl:[],dl:0,ul:0,up:0,ssid:'',nat:0},topP=[],topT=0,topPrev={};
function topSet(s){const now=performance.now(),seen={};
s.cl.forEach(c=>{const p=topPrev[c.mac];let dr=0,ur=0;
if(p&&now>p.t){const sec=(now-p.t)/1000;dr=(c.rx-p.rx)/sec;ur=(c.tx-p.tx)/sec;if(!(dr>=0)||dr>3e7)dr=0;if(!(ur>=0)||ur>3e7)ur=0;dr=p.dr*.4+dr*.6;ur=p.ur*.4+ur*.6}
c.dr=dr;c.ur=ur;seen[c.mac]={rx:c.rx||0,tx:c.tx||0,t:now,dr:dr,ur:ur}});topPrev=seen;
topD={cl:s.cl,dl:(s.hdl&&s.hdl.length?s.hdl[s.hdl.length-1]:0),ul:(s.hul&&s.hul.length?s.hul[s.hul.length-1]:0),up:s.up,ssid:s.ssid,nat:s.nat}}
function topNode(x,px,py,r,col,label,sub,subCol){x.beginPath();x.arc(px,py,r,0,7);x.fillStyle='#182131';x.fill();x.lineWidth=2;x.strokeStyle=col;x.shadowColor=col;x.shadowBlur=12;x.stroke();x.shadowBlur=0;
x.fillStyle='#e6edf7';x.textAlign='center';x.font='600 12px system-ui';x.fillText(label,px,py+r+15);if(sub){x.fillStyle=subCol||'#8a97ad';x.font='11px system-ui';x.fillText(sub,px,py+r+28)}}
function rateTxt(r){return r<1?'':fb(r)+'/s'}
function topFrame(t){requestAnimationFrame(topFrame);const c=$('cvTop');if(!c||document.hidden||!c.offsetParent)return;
const r=devicePixelRatio||1,W=c.clientWidth,H=c.clientHeight;if(c.width!==Math.round(W*r)){c.width=Math.round(W*r);c.height=Math.round(H*r)}
const x=c.getContext('2d');x.setTransform(r,0,0,r,0,0);x.clearRect(0,0,W,H);
const dt=Math.min(.05,(t-topT)/1000||.016);topT=t;
const wan={x:W/2,y:34},hub={x:W/2,y:H*.45},n=topD.cl.length,pts=[];
for(let i=0;i<n;i++){const a=Math.PI*(n===1?.5:.12+.76*i/(n-1));pts.push({x:W/2+Math.cos(a)*Math.min(W*.42,230),y:hub.y+30+Math.sin(a)*(H*.5-60)})}
const edges=[{a:wan,b:hub,d:topD.dl,u:topD.ul,on:topD.up}];pts.forEach((p,i)=>{const c=topD.cl[i];edges.push({a:hub,b:p,d:c.dr||0,u:c.ur||0,on:topD.up})});
edges.forEach(e=>{const tot=e.d+e.u;e.w=tot;x.lineWidth=1.5+Math.min(2.5,Math.log10(1+tot)/2);x.strokeStyle=tot>=1?'#3d5a8c':(e.on?'#2a3a58':'#1b2538');x.beginPath();x.moveTo(e.a.x,e.a.y);x.lineTo(e.b.x,e.b.y);x.stroke()});
const sum=edges.reduce((s,e)=>s+e.w,0),rate=Math.min(1,Math.log10(1+topD.dl+topD.ul)/6.5);
topP.forEach(p=>{p.t+=dt*(.35+rate*1.4)});topP=topP.filter(p=>p.t<1&&edges[p.e]);
const want=sum>0?Math.min(40,Math.round(4+rate*30)):0;
while(topP.length<want){let q=Math.random()*sum,k=0;for(;k<edges.length-1;k++){q-=edges[k].w;if(q<=0)break}const e=edges[k];if(!(e.w>0))break;
topP.push({e:k,t:0,up:Math.random()*e.w<e.u})}
topP.forEach(p=>{const e=edges[p.e],u=p.up?1-p.t:p.t,px=e.a.x+(e.b.x-e.a.x)*u,py=e.a.y+(e.b.y-e.a.y)*u;x.beginPath();x.arc(px,py,2.6,0,7);x.fillStyle=p.up?'#fb923c':'#38bdf8';x.shadowColor=x.fillStyle;x.shadowBlur=8;x.fill();x.shadowBlur=0});
topNode(x,wan.x,wan.y,16,topD.up?'#34d399':'#f87171','Internet',topD.up?(topD.ssid||'upstream'):'offline');
topNode(x,hub.x,hub.y,22,'#38bdf8','Gatekeeper',topD.nat?'NAT active':'');
pts.forEach((p,i)=>{const c=topD.cl[i],tot=(c.dr||0)+(c.ur||0);topNode(x,p.x,p.y,11,tot>=1?'#c4b5fd':'#a78bfa',devLabel(c).slice(0,14),tot>=1?('↓'+fb(c.dr||0)+' ↑'+fb(c.ur||0)).replace(/ B\b/g,'B'):(c.ip||''),tot>=1?'#e6edf7':'')})}
requestAnimationFrame(topFrame);
let qlAll=[];const qtn={1:'A',28:'AAAA',5:'CNAME',15:'MX',16:'TXT',12:'PTR',33:'SRV',65:'HTTPS',6:'SOA',2:'NS'};
const qcn=['forwarded','BLOCKED','cache','cache (stale)','local'];
function qlDraw(){const f=($('qlF').value||'').toLowerCase();const tb=$('qlT');tb.textContent='';
qlAll.filter(e=>!f||e.n.includes(f)||e.ip.includes(f)||(qcn[e.c]||'').toLowerCase().includes(f)).forEach(e=>{const tr=document.createElement('tr');
[e.ago+'s',e.ip,e.n,qtn[e.q]||e.q,qcn[e.c]||e.c].forEach((v,i)=>{const td=document.createElement('td');td.textContent=v;if(i===4&&e.c===1)td.className='w';tr.append(td)});tb.append(tr)})}
async function qlTick(){const d=$('qld');if(!d||!d.open||document.hidden)return;
try{const r=await fetch('/api/qlog',{cache:'no-store',credentials:'same-origin'});if(r.status!==200)return;const j=await r.json();
qlAll=j.list.map(e=>({...e,ago:Math.max(0,j.now-e.t)}));qlDraw()}catch(e){}}
if($('qld')){$('qlF').addEventListener('input',qlDraw);$('qld').addEventListener('toggle',qlTick);setInterval(qlTick,3000);
$('qlClear').addEventListener('click',async()=>{try{await blPost('/api/qlog/clear');qlAll=[];qlDraw()}catch(e){}})}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)tick()});
function qrMatrix(text){
const EC=[0,10,16,26,18,24,16,18,22,22,26],NB=[0,1,1,1,2,2,4,4,4,5,5],AL=[[],[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
const bytes=Array.from(new TextEncoder().encode(text));
const raw=v=>{let r=(16*v+128)*v+64;if(v>=2){const a=Math.floor(v/7)+2;r-=(25*a-10)*a-55;if(v>=7)r-=36}return r};
let v=1;for(;v<=10;v++){const cc=v<10?8:16;if(4+cc+8*bytes.length<=(Math.floor(raw(v)/8)-EC[v]*NB[v])*8)break}
if(v>10)return null;
const cc=v<10?8:16,rawCw=Math.floor(raw(v)/8),cap=rawCw-EC[v]*NB[v],bits=[];
const put=(val,n)=>{for(let i=n-1;i>=0;i--)bits.push((val>>>i)&1)};
put(4,4);put(bytes.length,cc);bytes.forEach(b=>put(b,8));
put(0,Math.min(4,cap*8-bits.length));while(bits.length%8)bits.push(0);
for(let p=0xEC;bits.length<cap*8;p^=0xEC^0x11)put(p,8);
const data=[];for(let i=0;i<bits.length;i+=8){let x=0;for(let k=0;k<8;k++)x=x<<1|bits[i+k];data.push(x)}
const ex=new Array(512),lg=new Array(256);let q=1;for(let i=0;i<255;i++){ex[i]=q;lg[q]=i;q<<=1;if(q&256)q^=0x11D}for(let i=255;i<512;i++)ex[i]=ex[i-255];
const mul=(a,b)=>a&&b?ex[lg[a]+lg[b]]:0;
let g=[1];for(let i=0;i<EC[v];i++){const n=new Array(g.length+1).fill(0);for(let j=0;j<g.length;j++){n[j]^=g[j];n[j+1]^=mul(g[j],ex[i])}g=n}
const rs=dat=>{const d=g.length-1,res=new Array(d).fill(0);for(const b of dat){const f=b^res[0];res.shift();res.push(0);if(f)for(let i=0;i<d;i++)res[i]^=mul(g[i+1],f)}return res};
const nb=NB[v],ecl=EC[v],nShort=nb-rawCw%nb,shortLen=Math.floor(rawCw/nb),blocks=[];let k0=0;
for(let i=0;i<nb;i++){const len=shortLen-ecl+(i<nShort?0:1),dat=data.slice(k0,k0+len);k0+=len;blocks.push([dat,rs(dat)])}
const out=[];for(let i=0;i<shortLen-ecl+1;i++)blocks.forEach(b=>{if(i<b[0].length)out.push(b[0][i])});
for(let i=0;i<ecl;i++)blocks.forEach(b=>out.push(b[1][i]));
const N=v*4+17,m=Array.from({length:N},()=>new Array(N).fill(0)),f=Array.from({length:N},()=>new Array(N).fill(false));
const set=(x,y,d)=>{m[y][x]=d?1:0;f[y][x]=true};
for(let i=0;i<N;i++){set(6,i,i%2==0);set(i,6,i%2==0)}
const finder=(cx,cy)=>{for(let dy=-4;dy<=4;dy++)for(let dx=-4;dx<=4;dx++){const d=Math.max(Math.abs(dx),Math.abs(dy)),x=cx+dx,y=cy+dy;if(x>=0&&x<N&&y>=0&&y<N)set(x,y,d!=2&&d!=4)}};
finder(3,3);finder(N-4,3);finder(3,N-4);
const al=AL[v];for(let i=0;i<al.length;i++)for(let j=0;j<al.length;j++){if((i==0&&j==0)||(i==0&&j==al.length-1)||(i==al.length-1&&j==0))continue;
for(let dy=-2;dy<=2;dy++)for(let dx=-2;dx<=2;dx++)set(al[i]+dx,al[j]+dy,Math.max(Math.abs(dx),Math.abs(dy))!=1)}
const fmt=(sp,mask)=>{const d=mask;let r=d;for(let i=0;i<10;i++)r=(r<<1)^((r>>>9)*0x537);const b=((d<<10)|r)^0x5412,bt=i=>(b>>>i)&1;
for(let i=0;i<=5;i++)sp(8,i,bt(i));sp(8,7,bt(6));sp(8,8,bt(7));sp(7,8,bt(8));for(let i=9;i<15;i++)sp(14-i,8,bt(i));
for(let i=0;i<8;i++)sp(N-1-i,8,bt(i));for(let i=8;i<15;i++)sp(8,N-15+i,bt(i));sp(8,N-8,1)};
fmt(set,0);
if(v>=7){let r=v;for(let i=0;i<12;i++)r=(r<<1)^((r>>>11)*0x1F25);const b=(v<<12)|r;for(let i=0;i<18;i++){const c=(b>>>i)&1,a=N-11+i%3,bb=Math.floor(i/3);set(a,bb,c);set(bb,a,c)}}
let i=0;const total=out.length*8;
for(let right=N-1;right>=1;right-=2){if(right==6)right=5;for(let vert=0;vert<N;vert++)for(let j=0;j<2;j++){const x=right-j,up=((right+1)&2)==0,y=up?N-1-vert:vert;if(!f[y][x]&&i<total){m[y][x]=(out[i>>>3]>>>(7-(i&7)))&1;i++}}}
const MK=[(x,y)=>(x+y)%2==0,(x,y)=>y%2==0,(x,y)=>x%3==0,(x,y)=>(x+y)%3==0,(x,y)=>(Math.floor(x/3)+Math.floor(y/2))%2==0,(x,y)=>x*y%2+x*y%3==0,(x,y)=>(x*y%2+x*y%3)%2==0,(x,y)=>((x+y)%2+x*y%3)%2==0];
const pen=t=>{let s=0,dark=0;for(let y=0;y<N;y++)for(let x=0;x<N;x++){dark+=t[y][x];if(x<N-1&&y<N-1&&t[y][x]==t[y][x+1]&&t[y][x]==t[y+1][x]&&t[y][x]==t[y+1][x+1])s+=3}
for(let a=0;a<N;a++){let rr=1,cr=1;for(let b=1;b<=N;b++){if(b<N&&t[a][b]==t[a][b-1])rr++;else{if(rr>=5)s+=rr-2;rr=1}if(b<N&&t[b][a]==t[b-1][a])cr++;else{if(cr>=5)s+=cr-2;cr=1}}}
s+=10*(Math.ceil(Math.abs(dark*20-N*N*10)/(N*N))-1);return s};
let best=null,bs=1e9;for(let mk=0;mk<8;mk++){const t=m.map(r=>r.slice());for(let y=0;y<N;y++)for(let x=0;x<N;x++)if(!f[y][x]&&MK[mk](x,y))t[y][x]^=1;fmt((x,y,d)=>{t[y][x]=d?1:0},mk);const p=pen(t);if(p<bs){bs=p;best=t}}
return best}
async function renameDev(mac,cur){const n=prompt('Name for '+mac+' (blank removes it, max 23 characters)',cur);if(n===null)return;
try{const r=await fetch('/api/nick?mac='+encodeURIComponent(mac)+'&name='+encodeURIComponent(n)+'&csrf='+encodeURIComponent(csrf),{method:'POST',credentials:'same-origin'});const j=await r.json();if(!r.ok||!j.ok)throw new Error(j.err||('error '+r.status));if($('knd')&&$('knd').open)loadKnown()}
catch(e){alert('Failed: '+(e.message||e))}}
function wq(t){return t.replace(/[\\;,:"]/g,'\\$&')}
async function showQr(){const st=$('qrSt'),c=$('cvQr');st.textContent='';
try{const r=await fetch('/api/wifiqr',{cache:'no-store',credentials:'same-origin'});if(!r.ok)throw new Error('error '+r.status);const j=await r.json();
const txt='WIFI:T:'+j.sec+';S:'+wq(j.ssid)+';P:'+wq(j.pass)+';'+(j.hid?'H:true;':'')+';';
const m=qrMatrix(txt);if(!m){st.textContent='Network name or password is too long for a QR code';return}
const N=m.length,q=4,sc=6,W=(N+2*q)*sc;c.width=W;c.height=W;const x=c.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,W,W);x.fillStyle='#000';
for(let y=0;y<N;y++)for(let i=0;i<N;i++)if(m[y][i])x.fillRect((i+q)*sc,(y+q)*sc,sc,sc);
c.style.display='block';$('qrHide').classList.remove('hidden');st.textContent='Network '+j.ssid+' ('+(j.sec==='SAE'?'WPA3':'WPA2/WPA3')+'). The code contains the Wi-Fi password: do not share a screenshot.'}
catch(e){st.textContent='Failed: '+(e.message||e)}}
function hideQr(){const c=$('cvQr');c.style.display='none';c.width=1;c.height=1;$('qrHide').classList.add('hidden');$('qrSt').textContent=''}
if($('qrBtn')){$('qrBtn').addEventListener('click',showQr);$('qrHide').addEventListener('click',hideQr)}
async function doRestore(){const f=$('rsFile').files[0],st=$('rsSt');if(!f){st.textContent='Choose a backup file first';return}
if(f.size>20000){st.textContent='File too large';return}
if(!confirm('Restore from this file? The lists in it replace the current ones.'))return;
try{const t=await f.text();const r=await fetch('/api/restore',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'csrf='+encodeURIComponent(csrf)+'&data='+encodeURIComponent(t),credentials:'same-origin'});
const j=await r.json();st.textContent=j.msg||(r.ok?'Done':'error '+r.status)}catch(e){st.textContent='Failed: '+(e.message||e)}}
if($('rsBtn'))$('rsBtn').addEventListener('click',doRestore);
setInterval(tick,2000);tick();
)=====";

static const char LOGO_SVG[] PROGMEM = R"=====(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#38bdf8"/><stop offset="1" stop-color="#a78bfa"/></linearGradient></defs><path d="M32 4 56 13v17c0 15-10 26-24 30C18 56 8 45 8 30V13z" fill="#131a26" stroke="url(#g)" stroke-width="4" stroke-linejoin="round"/><path d="M23 30v-4a9 9 0 0 1 18 0v4" fill="none" stroke="url(#g)" stroke-width="4" stroke-linecap="round"/><rect x="19" y="30" width="26" height="18" rx="4" fill="url(#g)"/><circle cx="32" cy="38" r="3" fill="#131a26"/><path d="M32 40v4" stroke="#131a26" stroke-width="3" stroke-linecap="round"/></svg>)=====";
static void handleLogo() {                                             // browser tab icon and header logo: no login needed
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  server.sendHeader("Cache-Control", "public, max-age=86400");
  server.sendHeader("X-Content-Type-Options", "nosniff");
  server.sendHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'");
  server.send_P(200, "image/svg+xml", LOGO_SVG);
}

static void page(int code, const String& body) {      // sent in pieces: head, stylesheet, body, end (no second copy of the big page in memory)
  secHeaders();
  static const char H1[] = "<!doctype html><html lang=en><head><meta charset=utf-8>"
         "<meta name=viewport content='width=device-width,initial-scale=1'><meta name=color-scheme content=dark>"
         "<link rel=icon type=image/svg+xml href=/logo.svg><meta name=theme-color content='#0b0f17'><title>Gatekeeper S3</title><style>";
  static const char H2[] = "</style></head><body>", H3[] = "</body></html>";
  const size_t cl = sizeof(CSS) - 1;
  server.setContentLength(sizeof(H1) - 1 + cl + sizeof(H2) - 1 + body.length() + sizeof(H3) - 1);
  server.send(code, "text/html", "");
  server.sendContent(H1, sizeof(H1) - 1);
  server.sendContent(CSS, cl);
  server.sendContent(H2, sizeof(H2) - 1);
  if (body.length()) server.sendContent(body.c_str(), body.length());
  server.sendContent(H3, sizeof(H3) - 1);
}

// ------------------------------------------------------------------ stats API
static const char* authName(wifi_auth_mode_t a) {
  switch (a) {
    case WIFI_AUTH_OPEN: return "Open";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA";
    case WIFI_AUTH_WPA2_PSK: return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK: return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    default: return "Other";
  }
}
static String histArr(const uint32_t* a, uint8_t head) {
  String o = "[";
  for (int i = 0; i < HN; i++) { if (i) o += ','; o += String(a[(head + i) % HN]); }
  return o + "]";
}
static String histArrU8(const uint8_t* a, uint8_t head) {
  String o = "[";
  for (int i = 0; i < CPU_HN; i++) { if (i) o += ','; o += String(a[(head + i) % CPU_HN]); }
  return o + "]";
}

static String jsonLines(const String& txt, int maxLines) {              // "a","b","c" for a multi-line string
  String o; int i = 0, L = txt.length(), n = 0;
  while (i < L && n < maxLines) {
    int j = txt.indexOf('\n', i);
    if (j < 0) j = L;
    String t = txt.substring(i, j);
    i = j + 1;
    if (!t.length()) continue;
    if (n) o += ',';
    o += "\""; o += jsonEsc(t); o += "\"";
    n++;
  }
  return o;
}

static String buildStats() {
  uint32_t dl[HN], ul[HN], cd, cu; uint8_t head; uint64_t sd, su;
  portENTER_CRITICAL(&histMux);
  memcpy(dl, hDl, sizeof(dl)); memcpy(ul, hUl, sizeof(ul));
  head = hHead; cd = curDl; cu = curUl; sd = sessDown; su = sessUp;
  portEXIT_CRITICAL(&histMux);

  wifi_ap_record_t rec; memset(&rec, 0, sizeof(rec));
  bool have = staUp && esp_wifi_sta_get_ap_info(&rec) == ESP_OK;
  uint8_t pc = 0; wifi_second_chan_t sc; esp_wifi_get_channel(&pc, &sc);
  int8_t tq = 0; esp_wifi_get_max_tx_power(&tq);

  char buf[64];
  String phy = "";
  if (have) { if (rec.phy_11b) phy += "b"; if (rec.phy_11g) phy += (phy.length() ? "/g" : "g"); if (rec.phy_11n) phy += (phy.length() ? "/n" : "n"); }
  if (have) snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", rec.bssid[0], rec.bssid[1], rec.bssid[2], rec.bssid[3], rec.bssid[4], rec.bssid[5]);
  else buf[0] = 0;

  String j; j.reserve(3800);
  j += "{\"up\":"; j += staUp ? 1 : 0;
  j += ",\"cfg\":"; j += cfg.staSsid.length() ? 1 : 0;
  j += ",\"nat\":"; j += natDone ? 1 : 0;
  j += ",\"ip\":\""; j += WiFi.localIP().toString();
  j += "\",\"gw\":\""; j += WiFi.gatewayIP().toString();
  j += "\",\"ssid\":\""; j += jsonEsc(have ? String((char*)rec.ssid) : String(""));
  j += "\",\"bssid\":\""; j += buf;
  j += "\",\"rssi\":"; j += have ? (int)rec.rssi : -100;
  j += ",\"sec\":\""; j += have ? authName(rec.authmode) : "";
  j += "\",\"phy\":\""; j += phy;
  j += "\",\"ch\":"; j += (int)pc;
  {
    wifi_bandwidth_t ab = WIFI_BW_HT20, sb = WIFI_BW_HT20;
    esp_wifi_get_bandwidth(WIFI_IF_AP, &ab); esp_wifi_get_bandwidth(WIFI_IF_STA, &sb);
    String bw = have ? (rec.second == WIFI_SECOND_CHAN_NONE ? "upstream link 20 MHz" : "upstream link 40 MHz") : String("no upstream");
    bw += ab == WIFI_BW_HT40 ? ", own Wi-Fi allowed 40 MHz" : ", own Wi-Fi 20 MHz";
    j += ",\"bw\":\""; j += bw; j += "\"";
  }
  j += ",\"txp\":"; j += String(tq / 4.0f, 1);
  j += ",\"dl\":"; j += cd; j += ",\"ul\":"; j += cu;
  j += ",\"sd\":"; j += String((unsigned long long)sd);
  j += ",\"su\":"; j += String((unsigned long long)su);
  j += ",\"ld\":"; j += String((unsigned long long)(life0Down + sd));
  j += ",\"lu\":"; j += String((unsigned long long)(life0Up + su));
  j += ",\"pd\":"; j += apTxPk; j += ",\"pu\":"; j += staTxPk;
  j += ",\"heap\":"; j += ESP.getFreeHeap() / 1024;
  j += ",\"minheap\":"; j += ESP.getMinFreeHeap() / 1024;
  j += ",\"psram\":"; j += ESP.getFreePsram() / 1024;
  j += ",\"temp\":"; j += String(temperatureRead(), 1);
  j += ",\"cpu\":"; j += ESP.getCpuFreqMHz();
  j += ",\"upt\":"; j += millis() / 1000;
  j += ",\"max\":"; j += (int)(cfg.maxCli > ESP_WIFI_MAX_CONN_NUM ? ESP_WIFI_MAX_CONN_NUM : cfg.maxCli);
  j += ",\"vpn\":\""; j += jsonEsc(vpnStatusText()); j += "\"";
  j += ",\"c0\":"; j += cpuCur0; j += ",\"c1\":"; j += cpuCur1;
  j += ",\"cl\":[";
  wifi_sta_list_t sl; memset(&sl, 0, sizeof(sl));
  esp_wifi_ap_get_sta_list(&sl);
  for (int i = 0; i < sl.num; i++) {
    const uint8_t* m = sl.sta[i].mac;
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    if (i) j += ',';
    uint32_t lip = 0; char lname[32];
    leaseLookup(m, &lip, lname);
    j += "{\"mac\":\""; j += buf; j += "\",\"rssi\":"; j += (int)sl.sta[i].rssi;
    j += ",\"ip\":\""; if (lip) j += IPAddress(lip).toString(); j += "\",\"name\":\""; j += jsonEsc(String(lname)); j += "\",\"st\":"; j += staticIpOf(m) ? 1 : 0; j += ",\"t\":"; j += devType(m); j += ",\"pm\":"; j += (m[0] & 2) ? 1 : 0;
    { const char* nk = nickOf(m); if (nk) { j += ",\"nk\":\""; j += jsonEsc(String(nk)); j += "\""; } }
    if (lip) { uint8_t o3 = IPAddress(lip)[3]; j += ",\"rx\":"; j += String((double)trDl[o3], 0); j += ",\"tx\":"; j += String((double)trUl[o3], 0); }
    j += "}";
  }
  j += "],\"hdl\":"; j += histArr(dl, head);
  j += ",\"hul\":"; j += histArr(ul, head);
  j += ",\"hc0\":"; j += histArrU8(cpu0Hist, cpuHead);
  j += ",\"hc1\":"; j += histArrU8(cpu1Hist, cpuHead);
  j += ",\"log\":[";
  if (logMtx) xSemaphoreTake(logMtx, portMAX_DELAY);
  for (int i = 0; i < logCount; i++) {
    int idx = (logHead - logCount + i + LOGN * 2) % LOGN;
    if (i) j += ',';
    j += "\""; j += jsonEsc(logRing[idx]); j += "\"";
  }
  if (logMtx) xSemaphoreGive(logMtx);
  j += "],\"ab\":{\"on\":"; j += cfg.adblock ? 1 : 0;
  j += ",\"run\":"; j += dnsRunning ? 1 : 0;
  j += ",\"loading\":"; j += blLoading ? 1 : 0;
  j += ",\"q\":"; j += (uint32_t)dnsQ;
  j += ",\"bk\":"; j += (uint32_t)dnsBlocked;
  j += ",\"to\":"; j += (uint32_t)dnsTimeouts;
  j += ",\"md\":\""; j += blReady ? "tab" : "none"; j += "\"";
  j += ",\"n\":"; j += bl.count;
  j += ",\"blob\":"; j += (uint32_t)(bl.count * HB);
  j += ",\"mem\":"; j += blReady ? (uint32_t)(bl.count * HB) : 0;
  j += ",\"flb\":"; j += blFileBytes;
  j += ",\"raw\":"; j += bl.rawBytes;
  j += ",\"ps\":"; j += bl.inPsram ? 1 : 0;
  j += ",\"why\":\""; j += jsonEsc(blWhy); j += "\"";
  j += ",\"fcap\":"; j += bl.flashLimited ? 1 : 0; j += ",\"cap\":"; j += blCapEst;
  j += ",\"tr\":"; j += bl.truncated ? 1 : 0;
  j += ",\"fs\":"; j += blFsOk ? 1 : 0;
  j += ",\"sv\":"; j += blSaved ? 1 : 0;
  j += ",\"pz\":"; j += (blPauseUntil && (int32_t)(blPauseUntil - millis()) > 0) ? (uint32_t)((blPauseUntil - millis()) / 1000) + 1 : 0;
  j += ",\"ts\":"; j += cfg.lastUpd;
  j += ",\"auto\":"; j += cfg.autoDays;
  j += ",\"lat\":"; j += (uint32_t)dnsLatMs;
  j += ",\"src\":["; j += jsonLines(cfg.sources, 8); j += "]";
  j += ",\"sst\":["; j += jsonLines(cfg.srcStat, 8); j += "]";
  int cn = 0;
  for (int i = 0; i < cacheCap; i++) if (cache && cache[i].len) cn++;
  j += ",\"cn\":"; j += cn;
  j += ",\"ch\":"; j += (uint32_t)cacheHits;
  j += ",\"cm\":"; j += (uint32_t)cacheMiss;
  j += ",\"cs\":"; j += (uint32_t)cacheStaleServed;
  j += ",\"lq\":"; j += (uint32_t)(dnsQ0 + dnsQ);
  j += ",\"lb\":"; j += (uint32_t)(dnsB0 + dnsBlocked);
  j += ",\"fsT\":"; j += blFsOk ? (uint32_t)LittleFS.totalBytes() : 0;
  j += ",\"fsU\":"; j += blFsOk ? (uint32_t)LittleFS.usedBytes() : 0;
  j += ",\"fsC\":"; j += fsClaimed ? 1 : 0;
  j += ",\"clients\":[";
  {
    bool firstC = true; bool usedC[16] = {false};
    for (int k = 0; k < 8; k++) {                                    // top 8 clients by number of queries
      int best = -1;
      for (int i = 0; i < 16; i++) if (!usedC[i] && cst[i].ip && (best < 0 || cst[i].q > cst[best].q)) best = i;
      if (best < 0) break;
      usedC[best] = true;
      if (!firstC) j += ',';
      firstC = false;
      j += "{\"ip\":\""; j += IPAddress(cst[best].ip).toString();
      j += "\",\"q\":"; j += cst[best].q; j += ",\"b\":"; j += cst[best].b; j += "}";
    }
  }
  j += "]";
  j += ",\"recent\":[";
  bool firstR = true;
  for (int k = 0; k < 12; k++) {
    int ri = ((int)recentHead - 1 - k + 24) % 12;
    if (!recentBl[ri][0]) continue;
    if (!firstR) j += ',';
    firstR = false;
    j += "\""; j += jsonEsc(String(recentBl[ri])); j += "\"";
  }
  j += "]}}";
  return j;
}

static void handleStats() {
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  if (!authed(false)) { server.send(401, "application/json", "{}"); return; }
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", buildStats());
}

// ------------------------------------------------------------------ pages
static String optn(int v, int cur, const char* t) {
  return String("<option value=") + v + (v == cur ? " selected" : "") + ">" + t + "</option>";
}
static String chk(const char* name, bool on, const char* label) {
  return String("<label class=ck><input type=checkbox name=") + name + (on ? " checked" : "") + "> " + label + "</label>";
}

struct LoginTrack { uint32_t ip; uint8_t fails; uint32_t lockUntil; };
static LoginTrack ltr[8];
static int ltFind(uint32_t ip, bool create) {                          // index of the tracking slot of a client IP
  int fr = -1, oldest = 0;
  for (int i = 0; i < 8; i++) {
    if (ltr[i].ip == ip) return i;
    if (!ltr[i].ip && fr < 0) fr = i;
    if (ltr[i].ip && (int32_t)(ltr[i].lockUntil - ltr[oldest].lockUntil) < 0) oldest = i;
  }
  if (!create) return -1;
  int k = fr >= 0 ? fr : oldest;
  ltr[k].ip = ip; ltr[k].fails = 0; ltr[k].lockUntil = 0;
  return k;
}
static bool loginLocked(uint32_t ip) {
  int k = ltFind(ip, false);
  return k >= 0 && ltr[k].lockUntil && (int32_t)(millis() - ltr[k].lockUntil) < 0;
}

// Goes back to the dashboard by itself as soon as the router answers again after a restart.
static String backScript() {
  return "<script nonce=\"" + curNonce + "\">setTimeout(function p(){var c=new AbortController(),t=setTimeout(function(){c.abort()},1500);"
         "fetch('/logo.svg?'+Date.now(),{cache:'no-store',signal:c.signal}).then(function(r){if(!r.ok)throw 0;location.replace('/')})"
         ".catch(function(){clearTimeout(t);setTimeout(p,700)})},3500)</script>";
}

static void handleRoot() {
  if (!gate()) return;
  if (!authed()) {
    bool locked = loginLocked((uint32_t)server.client().remoteIP());
    page(200, String("<div class=wrap style='max-width:380px;padding-top:12vh'><div class=card style='text-align:center'><img src=/logo.svg width=60 height=60 alt='' style='display:block;margin:0 auto 6px'><h1>Gatekeeper S3</h1>"
                     "<p class=sm>Admin login</p>") + (locked ? "<p class=w>Too many attempts. Try again later.</p>" : "") +
      "<form method=post action=/login><label>Password<input type=password name=pw autocomplete=current-password autofocus></label>"
      "<button class=wide>Log in</button></form></div></div>");
    return;
  }
  IPAddress sip = WiFi.localIP();
  bool clash = staUp && ((uint32_t)sip & 0x00FFFFFF) == ((uint32_t)apIp() & 0x00FFFFFF);
  String H = "<input type=hidden name=csrf value=" + csrf + ">";

  String b; b.reserve(psramFound() ? 98304 : 12000);                   // in one go: growing it step by step is slow
  b += "<div class=wrap><header class=top><a class=brand href=#ov><img src=/logo.svg width=36 height=36 alt=''><div><h1>Gatekeeper S3</h1><div class=sm>Secure router &amp; ad blocker</div></div></a>"
       "<nav><a href=#ov>Overview</a><a href=#dv>Devices</a><a href=#sc>Security</a><a href=#tl>Tools</a><a href=#st>Settings</a></nav>"
       "<div class=row>"
       "<span class=pill><span id=dot class=dot></span><span id=pill>Connecting...</span></span>"
       "<form method=post action=/logout>" + H + "<button class=sec>Log out</button></form></div></header>";

  if (clash) b += "<div class='card banner'><b class=wn>Subnet clash:</b> the upstream network uses the same subnet as this router's Wi-Fi. Change the AP subnet in settings.</div>";
  if (cfg.apMode == 1) b += "<div class='card banner'><b class=wn>Wi-Fi security:</b> WPA2/WPA3 mixed mode is on. Everyone who knows the Wi-Fi password can read the traffic of WPA2 devices, including this dashboard's login (plain HTTP). WPA3-only mode does not have that weakness.</div>";

  // ---- overview
  b += "<h2 class=sec id=ov>Overview</h2><div class=grid>"
       "<div class=card><h3>Upstream</h3><div id=t-up class=big>—</div><div id=t-ip class=sm>&nbsp;</div></div>"
       "<div class=card><h3>Download</h3><div id=t-dl class='big dl'>—</div></div>"
       "<div class=card><h3>Upload</h3><div id=t-ul class='big ul'>—</div></div>"
       "<div class=card><h3>Clients</h3><div id=t-cl class=big>—</div></div>"
       "<div class=card><h3>Uptime</h3><div id=t-upt class=big>—</div></div></div>";

  b += "<div class='grid g2'>"
       "<div class=card><h3>Traffic, last 60 s</h3><canvas id=cv></canvas>"
       "<div class=legend><span class=dl>&#9632; download (to clients)</span><span class=ul>&#9632; upload (upstream)</span></div></div>"
       "<div class=card><h3>CPU load per core, last 60 s</h3><canvas id=cvCpu></canvas>"
       "<div class=legend><span style='color:var(--ok)'>&#9632; core 0 <span id=c0v></span></span>"
       "<span style='color:var(--ac2)'>&#9632; core 1 <span id=c1v></span></span></div></div></div>";

  b += "<div class='grid g2'>"
       "<div class=card><h3>Upstream signal</h3>"
       "<div class=row style='margin-bottom:8px'><span class=bars id=sgb>"
       "<i style='height:20%'></i><i style='height:40%'></i><i style='height:60%'></i><i style='height:80%'></i><i style='height:100%'></i></span>"
       "<span><span id=sg-dbm class=big>—</span> <span class=sm><span id=sg-q></span><span id=sg-l></span></span></span></div>"
       "<div class=kv><span>Network</span><span id=k-ssid>—</span><span>BSSID</span><span id=k-bssid>—</span>"
       "<span>Channel (shared)</span><span id=k-ch>—</span><span>Security</span><span id=k-sec>—</span>"
       "<span>PHY</span><span id=k-phy>—</span><span>TX power</span><span id=k-txp>—</span><span>Bandwidth</span><span id=k-bw>—</span>"
       "<span>Gateway</span><span id=k-gw>—</span></div></div>"
       "<div class=card><h3>Data usage</h3><div class=kv>"
       "<span>Session &#8595;</span><span id=s-dl class=dl>—</span><span>Session &#8593;</span><span id=s-ul class=ul>—</span>"
       "<span>Lifetime &#8595;</span><span id=l-dl class=dl>—</span><span>Lifetime &#8593;</span><span id=l-ul class=ul>—</span>"
       "<span>Packets &#8595;</span><span id=p-dl>—</span><span>Packets &#8593;</span><span id=p-ul>—</span></div></div></div>";

  b += "<div class=card><h3>Network topology</h3><canvas id=cvTop style='height:280px'></canvas>"
       "<div class=legend><span class=dl>&#9632; download</span><span class=ul>&#9632; upload</span><span>line and dots per device = its own traffic</span></div></div>";

  b += "<div class='grid g2'>"
       "<div class=card><h3>System</h3><div class=kv>"
       "<span>Free heap</span><span id=y-heap>—</span><span>PSRAM</span><span id=y-psram>—</span>"
       "<span>Chip temp</span><span id=y-temp>—</span><span>CPU</span><span id=y-cpu>—</span>"
       "<span>NAT</span><span id=y-nat>—</span><span>VPN</span><span id=y-vpn>—</span></div></div>"
       "<div class=card><h3>Security posture</h3><div class=kv>"
       "<span>Wi-Fi encryption</span><span class=" + String(cfg.apMode == 0 ? "ok" : "wn") + ">" + (cfg.apMode == 0 ? "WPA3 only" : "WPA2/WPA3 mixed") + "</span>"
       "<span>Ad blocker</span><span class=" + String(cfg.adblock ? "ok" : "wn") + ">" + (cfg.adblock ? "on" : "off") + "</span>"
       "<span>VPN uplink</span><span class=" + String(cfg.vpn ? "ok" : "sm") + ">" + (cfg.vpn ? "on" : "off") + "</span>"
       "<span>Device filter</span><span>" + (cfg.macMode == 0 ? "off" : cfg.macMode == 1 ? "block list" : "allow list") + "</span>"
       "<span>Schedules</span><span>" + String((int)schN) + " rule(s)</span>"
       "<span>Backup upstream</span><span>" + (cfg.staSsid2.length() ? esc(cfg.staSsid2) : String("none")) + "</span></div></div></div>";

  // ---- devices
  b += "<h2 class=sec id=dv>Devices</h2>"
       "<div class=card style='overflow-x:auto'><h3>Connected clients</h3><table><thead><tr><th>Device</th><th>IP</th><th>Usage</th><th>Signal</th><th></th></tr></thead><tbody id=clt></tbody></table>"
       "<p class=sm style='margin:8px 0 0'>Rename gives a device your own name. Usage counts since the router started. A new device joining flashes the LED amber and is written to the log.</p></div>"
       "<div class=card style='overflow-x:auto;margin-top:12px'><details id=knd><summary>Known devices (seen before, also offline) &mdash; reserve a fixed IP here</summary>"
       "<table><thead><tr><th>Device</th><th>IP</th><th>MAC</th><th>State</th><th></th></tr></thead><tbody id=knT></tbody></table>"
       "<p class=sm>Names come from the device itself (DHCP) unless you gave it a name. Phones with a private Wi-Fi address often show no name: the type and the last digits of the MAC help to recognise them.</p></details></div>";

  // ---- security heading (ad blocker and query log follow)
  b += "<h2 class=sec id=sc>Security &amp; ad blocking</h2><div id=cfgdata data-csrf='" + csrf + "' hidden></div>";

  // ad blocker
  b += "<div class=card style='margin:12px 0'><h3>Ad blocker (DNS)</h3>";
  if (!cfg.adblock) {
    b += "<p class=sm>Disabled. Turn it on under Hardware &amp; features, save, then reconnect your devices after the reboot so they pick up this router as DNS server.</p></div>";
  } else {
    b += "<div class=kv><span>Status</span><span id=ab-run>-</span><span>Queries</span><span id=ab-q>-</span>"
         "<span>Blocked</span><span id=ab-b>-</span><span>Block rate</span><span id=ab-p>-</span>"
         "<span>Lifetime</span><span id=ab-life>-</span>"
         "<span>Domains in list</span><span id=ab-n>-</span><span>List memory</span><span id=ab-m>-</span><span>Lookups</span><span id=ab-lk>-</span>"
         "<span>Compared to plain text</span><span id=ab-s>-</span><span>Blocklist in flash</span><span id=ab-w>-</span>"
         "<span>Flash volume</span><span id=ab-fs>-</span><span>DNS cache</span><span id=ab-cache>-</span>"
         "<span>Upstream timeouts</span><span id=ab-t>-</span><span>Upstream latency</span><span id=ab-lat>-</span></div>"
         "<div class=row style='margin-top:12px'><button id=pz5 type=button class=sec>Pause 5 min</button>"
         "<button id=pz30 type=button class=sec>Pause 30 min</button><button id=pzoff type=button class=sec>Resume</button>"
         "<span id=pzSt class=wn></span></div>"
         "<h3 style='margin-top:16px'>Blocklist sources</h3>"
         "<form method=post action=/sources>" + H +
         "<label>One HTTPS URL per line, up to 8 <small>(hosts or one-domain-per-line lists; they are merged into one blocklist. The server must allow cross-origin downloads: GitHub raw and jsDelivr do)</small>"
         "<textarea name=sources rows=5 spellcheck=false>" + esc(cfg.sources) + "</textarea></label>"
         "<div id=sugg></div>"
         "<label>Automatic update <small>(runs while the dashboard is open)</small><select name=auto>" +
           optn(0, cfg.autoDays, "Off") + optn(1, cfg.autoDays, "Daily") + optn(3, cfg.autoDays, "Every 3 days") + optn(7, cfg.autoDays, "Weekly") +
         "</select></label><button>Save sources</button></form>"
         "<div class=row style='margin-top:10px'><button id=blAll type=button>Update all lists now</button>"
         "<button id=blClear type=button class=sec>Clear list</button><span id=blSt class=sm></span></div>"
         "<div class=kv style='margin-top:8px'><span>Last update</span><span id=ab-upd>-</span></div>"
         "<div id=ab-src class=sm style='white-space:pre-wrap;margin-top:6px'></div>"
         "<label>Or load a single list file from this device<input type=file id=blFile accept='.txt,.hosts,text/plain'></label>"
         "<div class=row><button id=blFileBtn type=button class=sec>Load file</button></div>"
         "<h3 style='margin-top:16px'>Top clients</h3><table><thead><tr><th>Device IP</th><th>Queries</th><th>Blocked</th></tr></thead><tbody id=ab-c></tbody></table>"
         "<h3 style='margin-top:16px'>Recently blocked <span class=sm>(tap to allow)</span></h3><div id=ab-r class=sm></div>"
         "<form method=post action=/allow>" + H +
         "<label>Allowlist, one domain per line <small>(applies immediately)</small><textarea name=allow rows=4>" + esc(cfg.allow) + "</textarea></label>"
         "<button>Save allowlist</button></form>"
         "<form method=post action=/records>" + H +
         "<label>Local DNS records, one per line: name ip <small>(example: nas.lan 192.168.4.20; router.lan is built in; saved permanently)</small>"
         "<textarea name=records rows=4>" + esc(cfg.records) + "</textarea></label>"
         "<button>Save records</button></form></div>";
  }

  // DNS query log
  if (cfg.adblock && cfg.qlog) {
    b += "<details id=qld class=card style='margin:12px 0'><summary>DNS query log <span class=sm>(RAM only, newest first)</span></summary>"
         "<div class=row style='margin:8px 0'><input id=qlF placeholder='filter by name, device IP or result' style='flex:1'>"
         "<button id=qlClear type=button class=sec>Clear</button></div>"
         "<div style='max-height:340px;overflow:auto'><table><thead><tr><th>Ago</th><th>Device</th><th>Name</th><th>Type</th><th>Result</th></tr></thead>"
         "<tbody id=qlT></tbody></table></div></details>";
  }

  // ---- tools
  b += "<h2 class=sec id=tl>Tools</h2>"
       "<div class='grid g2'>"
       "<div class=card><h3>Nearby networks &amp; RF congestion</h3><p class=sm>A scan briefly interrupts Wi-Fi (2-3 s). Tap a network to use it as upstream.</p>"
       "<div class=row><button id=scanBtn type=button>Scan</button><span id=scanSt class=sm></span></div>"
       "<canvas id=chu style='height:120px;margin-top:8px'></canvas><p class=sm id=rfSum></p>"
       "<table><thead><tr><th>Network</th><th>Ch</th><th>Signal</th><th>Sec</th></tr></thead><tbody id=scanT></tbody></table></div>"
       "<div class=card><h3>Link speed test</h3><p class=sm>Measures router &rarr; this device over Wi-Fi (3 MB). It does not measure your internet speed.</p>"
       "<div class=row><button id=spBtn type=button>Run test</button></div>"
       "<div id=spRes class=big style='margin-top:8px'>—</div><div id=spSub class=sm></div></div></div>"
       "<div class='grid g2'>"
       "<div class=card><h3>Console</h3><pre id=conOut class=con>Type help</pre>"
       "<div class=row><input id=conIn autocomplete=off spellcheck=false placeholder='status, clients, nick, sched, static add ...' style='flex:1;min-width:0'><button id=conGo type=button>Run</button></div></div>"
       "<div class=card><h3>Join this Wi-Fi</h3><p class=sm>Show a QR code that phones scan to join without typing the password. It is made in your browser; the password is only sent to you, the logged-in admin.</p>"
       "<div class=row><button id=qrBtn type=button>Show QR code</button><button id=qrHide type=button class='sec hidden'>Hide</button></div>"
       "<canvas id=cvQr width=1 height=1 style='display:none;width:230px;height:230px;margin-top:10px;border-radius:10px'></canvas><p id=qrSt class=sm></p></div></div>"
       "<div class=card><h3>Backup &amp; restore</h3>"
       "<p class=sm>The backup file holds device filter, fixed IPs, device names, schedules, blocklist sources, auto-update and port forwards. It contains <b>no</b> passwords or keys "
       "(Wi-Fi, upstream, admin, VPN), so those are not restored: they stay as they are now.</p>"
       "<div class=row><a class=btn href=/api/backup>Download backup</a></div>"
       "<div class=row style='margin-top:10px'><input type=file id=rsFile accept='.txt,text/plain' style='flex:1;min-width:0'><button id=rsBtn type=button class=sec>Restore</button></div>"
       "<p id=rsSt class=sm></p></div>";

  // ---- settings
  b += "<h2 class=sec id=st>Settings</h2>";

  int tzIdx = cfg.tz == "UTC0" ? 0 : cfg.tz == "CET-1CEST,M3.5.0,M10.5.0/3" ? 1 : cfg.tz == "EST5EDT,M3.2.0,M11.1.0" ? 2 : cfg.tz == "PST8PDT,M3.2.0,M11.1.0" ? 3 : 4;
  b += "<form method=post action=/save>" + H +
       "<details id=dWan><summary>Upstream (WAN) settings</summary>"
       "<label>SSID<input name=sta_ssid maxlength=32 value='" + esc(cfg.staSsid) + "'></label>"
       "<label>Password <small>(blank = keep)</small><input type=password name=sta_pass maxlength=63 autocomplete=off></label>"
       "<label>Backup SSID <small>(optional: used after 3 failed attempts on the main network, and the other way round)</small><input name=sta_ssid2 maxlength=32 value='" + esc(cfg.staSsid2) + "'></label>"
       "<label>Backup password <small>(blank = keep)</small><input type=password name=sta_pass2 maxlength=63 autocomplete=off></label>"
       "<label>Minimum upstream security<select name=sta_min>" +
         optn(0, cfg.staMinSec, "WPA2 or better") + optn(1, cfg.staMinSec, "WPA2/WPA3 mixed or better") + optn(2, cfg.staMinSec, "WPA3 only") +
       "</select></label>" + chk("sta_pmf", cfg.staPmfReq, "Require PMF from upstream router") +
       "<label>DNS server 1<input name=dns1 maxlength=15 value='" + esc(cfg.dns1) + "'></label>"
       "<label>DNS server 2<input name=dns2 maxlength=15 value='" + esc(cfg.dns2) + "'></label>"
       "<label>DHCP lease time (minutes)<input type=number name=dhcp_lease min=1 max=10080 value=" + String(cfg.dhcpLeaseMin) + "></label>"
"<label>Timezone<select name=tz>" +
  optn(0, tzIdx, "UTC") + optn(1, tzIdx, "Central Europe") + optn(2, tzIdx, "US Eastern") + optn(3, tzIdx, "US Pacific") + optn(4, tzIdx, "Custom (use the field below)") +
"</select></label>"
"<label>Timezone custom<input name=tz_custom maxlength=64 value='" + esc(cfg.tz) + "'></label>"
"<label>Auto-reboot if upstream is down for N minutes <small>(0 = off)</small><input type=number name=wd min=0 max=1440 value=" + String(cfg.wdMin) + "></label></details>"

       "<details><summary>Wi-Fi (LAN) settings</summary>"
       "<label>SSID<input name=ap_ssid maxlength=32 value='" + esc(cfg.apSsid) + "'></label>"
       "<label>Password <small>(blank = keep, 8-63 chars)</small><input type=password name=ap_pass maxlength=63 autocomplete=off></label>"
       "<label>Security<select name=ap_mode>" + optn(0, cfg.apMode, "WPA3 only (PMF always on, most secure)") +
         optn(1, cfg.apMode, "WPA2/WPA3 mixed (older devices)") + "</select></label>" +
       chk("pmf_req", cfg.pmfReq, "Require PMF in mixed mode (blocks WPA2-only devices)") + chk("hidden", cfg.hidden, "Hide SSID") +
       "<label>Channel 1-13 <small>(follows the upstream channel while connected)</small><input type=number name=ap_chan min=1 max=13 value=" + String(cfg.apChannel) + "></label>"
       "<label>Country code <small>(01 = world safe, or e.g. NL, DE, US)</small><input name=country maxlength=2 value='" + esc(cfg.country) + "'></label>"
       "<label>PHY mode<select name=wifi_proto>" + optn(0, cfg.wifiProtocol, "802.11 b/g (slow, old devices)") + optn(1, cfg.wifiProtocol, "802.11 b/g/n, 20 MHz") +
         optn(2, cfg.wifiProtocol, "802.11 b/g/n, 40 MHz (often unstable)") + optn(3, cfg.wifiProtocol, "802.11 g/n, 20 MHz, no 11b (recommended)") +
         optn(4, cfg.wifiProtocol, "802.11 g/n, 40 MHz, no 11b (often unstable)") + "</select><small>20 MHz is the best choice in most homes. 40 MHz needs a strong signal and quiet air; it can cause disconnects and lower speed.</small></label>"
       "<label>Transmit power<select name=tx_power>" + optn(8, cfg.txPower, "Minimum (~2 dBm)") + optn(20, cfg.txPower, "Low (~5 dBm)") +
         optn(44, cfg.txPower, "Medium (~11 dBm)") + optn(60, cfg.txPower, "High (~15 dBm)") + optn(78, cfg.txPower, "Maximum (~19.5 dBm)") + "</select></label>"
       "<label>Max clients (1-16) <small>the Wi-Fi chip itself allows at most " + String(ESP_WIFI_MAX_CONN_NUM) + " at the same time</small><input type=number name=max_cli min=1 max=16 value=" + String(cfg.maxCli) + "></label>"
       "<label>Subnet 192.168.x.0 (x = 1-254)<input type=number name=ap_oct min=1 max=254 value=" + String(cfg.apOct) + "></label></details>"

       "<details><summary>Hardware &amp; features</summary>"
       "<label>Status LED brightness<select name=led>" + optn(0, cfg.ledBright, "Off") + optn(1, cfg.ledBright, "Low") +
         optn(2, cfg.ledBright, "Medium") + optn(3, cfg.ledBright, "High") + "</select></label>" +
       chk("adblock", cfg.adblock, "Enable DNS ad blocker (devices use this router as DNS server, reboots)") +
       chk("qlog", cfg.qlog, "Keep a DNS query log in RAM (shows browsing activity to admins, needs the ad blocker)") +
       chk("mdns", cfg.mdns, "Announce this router as gatekeeper.local (mDNS)") + "</details>"
"<button class=wide>Save &amp; reboot</button></form>";

  b += "<details><summary>Port forwarding (NAT)</summary><form method=post action=/fwd>" + H +
       "<label>Rules <small>(one per line: externalPort:internalIP:internalPort:protocol, protocol 6 = TCP or 17 = UDP; example 8080:192.168.4.20:80:6)</small>"
       "<textarea name=fwd_rules rows=4 spellcheck=false>" + esc(fwdRulesToString()) + "</textarea></label>"
       "<button>Save port forwarding</button></form>"
       "<p class=sm>This makes a device on this router's Wi-Fi reachable from the upstream network. The internal address must be 192.168." + String(cfg.apOct) +
       ".x. Only forward what you must, keep that device updated, and never forward admin interfaces. Rules apply immediately.</p></details>";

#if ENABLE_WIREGUARD
  b += "<details><summary>VPN (WireGuard uplink)</summary><form method=post action=/vpn>" + H +
       chk("ven", cfg.vpn, "Send all client traffic through the VPN (reboots; clients get no internet until the tunnel is up)") +
       "<label>This router's tunnel IP<input name=vip value='" + esc(cfg.vpnIp) + "'></label>"
       "<label>Private key of this router <small>(stored, never shown again; blank = keep)</small><input type=password name=vkey autocomplete=off placeholder='" + String(cfg.vpnKey.length() == 44 ? "stored" : "not set") + "'></label>"
       "<label>Public key of the VPN server<input name=vpub value='" + esc(cfg.vpnPeerKey) + "'></label>"
       "<label>Server address (host name or IP)<input name=vep value='" + esc(cfg.vpnEndpoint) + "'></label>"
       "<label>Server port<input type=number name=vport min=1 max=65535 value=" + String(cfg.vpnPort) + "></label>"
       "<button>Save VPN &amp; reboot</button></form>"
       "<p class=sm>Full tunnel: everything from your devices goes through the VPN, including their DNS lookups. If the tunnel is down, clients have no internet "
       "(kill switch); this dashboard stays reachable. The tunnel needs the correct time, which the router fetches by NTP at start-up. Port forwarding is not used while the VPN is on.</p></details>";
#else
  b += "<details><summary>VPN (WireGuard uplink)</summary><p class=sm>Not compiled in. Install the library <b>WireGuard-ESP32</b> in the Arduino Library Manager, "
       "set <b>ENABLE_WIREGUARD</b> to 1 at the top of the sketch and flash again.</p></details>";
#endif

  // password, actions
  b += "<details><summary>Device access (MAC filter)</summary><form method=post action=/macs>" + H +
       "<label>Mode<select name=mode>" + optn(0, cfg.macMode, "Off: every device with the Wi-Fi password may join") +
         optn(1, cfg.macMode, "Block the devices listed below") + optn(2, cfg.macMode, "Only allow the devices listed below") + "</select></label>"
       "<label>One device per line: MAC address, optional name <small>(example: AA:BB:CC:DD:EE:FF kids-tablet)</small>"
       "<textarea name=macs rows=5 spellcheck=false>" + esc(cfg.macs) + "</textarea></label>"
       "<button>Save device access</button></form>"
       "<p class=sm>Locked yourself out? Hold the BOOT button for 2 to 4 seconds to switch the filter off. Phones with a private Wi-Fi address use a "
       "different MAC per network and anyone can change theirs, so this is a convenience, not a security boundary.</p></details>";

  b += "<details><summary>Static DHCP (fixed IP per device)</summary><form method=post action=/static>" + H +
       "<label>One device per line: MAC address, IP address, optional name <small>(example: AA:BB:CC:DD:EE:FF 192.168." + String(cfg.apOct) + ".60 printer)</small>"
       "<textarea name=statics rows=6 spellcheck=false>" + esc(cfg.statics) + "</textarea></label>"
       "<button>Save static addresses</button></form>"
       "<p class=sm>Fixed addresses must be 192.168." + String(cfg.apOct) + "." + String(STATIC_MIN_HOST) + " to 192.168." + String(cfg.apOct) + ".254 (up to " + String(STATIC_MAX) +
       " devices); the router hands out the low addresses to everything else. The <b>Fix IP</b> button in the client table fills this list for you. "
       "A device that already has another address switches the next time it reconnects; the router disconnects it once so that this happens at once.</p></details>";

  b += "<details><summary>Schedule blocking (devices off the Wi-Fi at set times)</summary><form method=post action=/sched>" + H +
       "<label>One rule per line: MAC address, time window <small>(example: AA:BB:CC:DD:EE:FF 22:00-07:00; the window may cross midnight; up to " + String(SCH_N) + " rules)</small>"
       "<textarea name=sched rows=4 spellcheck=false>" + esc(cfg.sched) + "</textarea></label>"
       "<button>Save schedule</button></form>"
       "<p class=sm>Inside its window the device is disconnected and cannot rejoin. Times use the timezone set above and need the router to know the time (" +
       String(time(nullptr) > 1700000000L ? "clock is set" : "clock not set yet: nothing is blocked until it is") +
       "). The device you are using right now cannot be scheduled while its window is active.</p></details>";

  b += "<details><summary>Firmware update (OTA)</summary><form method=post action='/update?csrf=" + csrf + "' enctype=multipart/form-data data-confirm='Flash this firmware? The router will reboot.'>"
       "<label>Compiled .bin (Arduino: Sketch &rarr; Export Compiled Binary)<input type=file name=fw accept='.bin' required></label>"
       "<button>Upload &amp; flash</button></form>"
       "<p class=sm>Needs an OTA-capable partition scheme (the default has one). There is no signature check, so only flash files you built yourself.</p></details>";
  b += "<details><summary>Admin password</summary><form method=post action=/password>" + H +
       "<label>Current<input type=password name=cur autocomplete=current-password></label>"
       "<label>New (min 12 chars)<input type=password name=new1 autocomplete=new-password></label>"
       "<button>Change password</button></form></details>"
       "<div class=row style='margin:14px 0'>"
       "<form method=post action=/reboot data-confirm='Reboot the router?'>" + H + "<button class=sec>Reboot</button></form>"
       "<form method=post action=/factory data-confirm='Erase ALL settings and credentials?'>" + H + "<button class=dg>Factory reset</button></form></div>"
       "<div class=card><h3>System log</h3><pre id=log></pre></div></div>";

  b += "<script nonce=\"" + curNonce + "\">";
  b += JS;
  b += "</script>";
  page(200, b);
}

static void handleLogin() {
  if (!gate()) return;
  uint32_t cip = (uint32_t)server.client().remoteIP();
  if (loginLocked(cip)) { page(429, "<div class=wrap><p class=w>Too many attempts from this device. Try again later.</p></div>"); return; }
  if (ctEq(kdf(cfg.salt, server.arg("pw")), cfg.hash)) {
    int k = ltFind(cip, false);
    if (k >= 0) { ltr[k].fails = 0; ltr[k].lockUntil = 0; }
    sid = randHex(16); csrf = randHex(16); sessLast = millis(); sessIp = cip;
    secHeaders();
    server.sendHeader("Set-Cookie", "sid=" + sid + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=600");
    server.sendHeader("Location", "/");
    server.send(303);
  } else {
    delay(1000);
    int k = ltFind(cip, true);
    if (++ltr[k].fails >= MAX_FAILS) {
      ltr[k].lockUntil = millis() + LOCKOUT_MS; if (!ltr[k].lockUntil) ltr[k].lockUntil = 1;
      ltr[k].fails = 0;
      logMsg(String("Login lockout for ") + IPAddress(cip).toString());
    }
    redirect("/");
  }
}


// ------------------------------------------------------------------ first-start setup (captive portal)
static bool setupConfirmed() { return (int32_t)(setupOkUntil - millis()) > 0 && setupOkUntil != 0; }

static void setupButtonPress() {                       // short BOOT press while in setup mode
  if (setupClosed) { ESP.restart(); return; }          // window had expired: start the portal again
  setupOkUntil = millis() + 300000UL;                  // the form is accepted for 5 minutes
  if ((int32_t)(setupUntil - setupOkUntil) < 0) setupUntil = setupOkUntil;
  logMsg("Setup: BOOT button pressed, the setup form is unlocked");
}

static void setupTick() {                              // called from maintenance(): close the portal when nobody finished the setup
  if (!setupMode || setupClosed) return;
  if ((int32_t)(millis() - setupUntil) > 0) {
    setupClosed = true; setupOkUntil = 0;
    WiFi.softAPdisconnect(true);
    logMsg("Setup window expired: Wi-Fi is off. Press BOOT once to start the setup again.");
    sPrintln("Setup window expired. Press the BOOT button once to start the setup again.");
  }
}

static bool setupAscii(const String& v, size_t mn, size_t mx) {   // printable ASCII only (what WPA allows)
  if (v.length() < mn || v.length() > mx) return false;
  for (size_t i = 0; i < v.length(); i++) { uint8_t c = (uint8_t)v[i]; if (c < 0x20 || c > 0x7E) return false; }
  return true;
}

static void setupPage() {                              // gate() has already set the nonce and checked that the client is on the AP
  if (!setupTok.length()) setupTok = randHex(16);      // created here, after Wi-Fi is up, so esp_random() is a true random source
  const bool ok = setupConfirmed();
  String b = F("<div class=wrap style='max-width:440px;padding-top:6vh'><div class=card><div style='text-align:center'>"
               "<img src=/logo.svg width=60 height=60 alt='' style='display:block;margin:0 auto 6px'><h1>Gatekeeper S3</h1>"
               "<p class=sm>First-time setup</p></div>"
               "<p id=hint class=wn>Step 1: press the <b>BOOT</b> button on the board once. This proves you are next to it.</p>"
               "<form method=post action=/setup/save><input type=hidden name=tok value='");
  b += setupTok;
  b += F("'><fieldset id=fs style='border:0;padding:0;margin:0'");
  if (!ok) b += F(" disabled");
  b += F("><label>Wi-Fi name for your network<input name=ssid maxlength=32 required autocomplete=off value='Gatekeeper'></label>"
         "<label>Wi-Fi password (12 to 63 characters)<input type=password name=pass minlength=12 maxlength=63 required autocomplete=new-password></label>"
         "<p class=sm>This password also opens the admin page. You can change it later in Settings.</p>"
         "<button class=wide>Save and start the router</button></fieldset></form>"
         "<p class=sm>While you set this up the network is open. Do it quickly and only at home.</p></div></div>");
  b += "<script nonce=\"" + curNonce + "\">";
  b += F("var h=document.getElementById('hint'),f=document.getElementById('fs');"
         "function poll(){fetch('/api/setup',{cache:'no-store'}).then(function(r){return r.text()}).then(function(t){"
         "if(t==='1'){f.disabled=false;h.className='ok';h.innerHTML='Step 2: choose a name and a password.';}"
         "else{f.disabled=true;h.className='wn';h.innerHTML='Step 1: press the <b>BOOT</b> button on the board once. This proves you are next to it.';}"
         "}).catch(function(){});}poll();setInterval(poll,1500);");
  b += "</script>";
  page(200, b);
}

static void handleSetupState() {                       // polled by the setup page: has the BOOT button been pressed?
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  secHeaders();
  server.send(200, "text/plain", (setupMode && setupConfirmed()) ? "1" : "0");
}

static void handleSetupSave() {
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  curNonce = randHex(8);
  if (!setupMode) { redirect("/"); return; }
  auto fail = [](const char* msg) {
    if (setupBad < 255) setupBad++;
    page(400, String("<div class=wrap style='max-width:440px;padding-top:6vh'><div class=card><p class=w>") + msg + "</p><a href=/>Back</a></div></div>");
  };
  if (setupBad >= 10) { fail("Too many failed attempts. Restart the board to try again."); return; }
  if (!setupConfirmed()) { fail("Press the BOOT button on the board first, then try again."); return; }
  if (!setupTok.length() || !ctEq(server.arg("tok"), setupTok)) { fail("This page has expired. Go back and reload it."); return; }
  String ssid = server.arg("ssid"), pass = server.arg("pass");
  if (!setupAscii(ssid, 1, 32) || ssid[0] == ' ' || ssid[ssid.length() - 1] == ' ') { fail("The Wi-Fi name must be 1 to 32 plain characters."); return; }
  if (ssid.startsWith("Gatekeeper-Setup")) { fail("Please choose a different Wi-Fi name."); return; }
  if (!setupAscii(pass, 12, 63)) { fail("The password must be 12 to 63 plain characters."); return; }

  cfg.apSsid = ssid; cfg.apPass = pass;
  cfg.salt = randHex(16); cfg.hash = kdf(cfg.salt, pass);
  setupTok = ""; setupMode = false; setupOkUntil = 0;
  saveCfg();
  logMsg("Setup finished: router configured, restarting");
  page(200, String("<div class=wrap style='max-width:440px;padding-top:6vh'><div class=card><p class=ok>Done. The router restarts now.</p>"
                   "<p>Join the Wi-Fi network <b>") + esc(ssid) + "</b> with the password you just chose, then open <b>http://192.168." + String(cfg.apOct) +
       ".1/</b> (or gatekeeper.local) and log in with the same password.</p>"
       "<p class=sm>Tip: set your home Wi-Fi as upstream under Settings to get online.</p></div></div>");
  rebootAt = millis() + 1200;
}

static bool validTz(const String& t) {                                 // POSIX TZ string, e.g. CET-1CEST,M3.5.0,M10.5.0/3
  if (t.length() < 1 || t.length() > 60) return false;
  for (size_t i = 0; i < t.length(); i++) {
    char c = t[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ',' || c == '.' || c == ':' || c == '/' || c == '+' || c == '-' || c == '<' || c == '>')) return false;
  }
  return true;
}
static bool validTx(int v) { return v == 8 || v == 20 || v == 44 || v == 60 || v == 78; }

static void handleSave() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { redirect("/"); return; }
  String ss = server.arg("sta_ssid"), sp = server.arg("sta_pass");
  String ss2 = server.arg("sta_ssid2"), sp2 = server.arg("sta_pass2");
  String as = server.arg("ap_ssid"),  ap = server.arg("ap_pass");
  String d1 = server.arg("dns1"), d2 = server.arg("dns2"), cc = server.arg("country");
  cc.trim(); cc.toUpperCase();
  int smin = server.arg("sta_min").toInt(), mode = server.arg("ap_mode").toInt(), chan = server.arg("ap_chan").toInt();
  int proto = server.arg("wifi_proto").toInt(), txp = server.arg("tx_power").toInt(), led = server.arg("led").toInt();
  int mc = server.arg("max_cli").toInt(), oct = server.arg("ap_oct").toInt(), wd = server.arg("wd").toInt();
  int dhcpLease = server.arg("dhcp_lease").toInt();
  String tzSel = server.arg("tz"), tzCustom = server.arg("tz_custom");
  tzCustom.trim();
  String newTz = cfg.tz;
  if (tzSel == "0") newTz = "UTC0";
  else if (tzSel == "1") newTz = "CET-1CEST,M3.5.0,M10.5.0/3";
  else if (tzSel == "2") newTz = "EST5EDT,M3.2.0,M11.1.0";
  else if (tzSel == "3") newTz = "PST8PDT,M3.2.0,M11.1.0";
  else if (tzSel == "4") newTz = tzCustom.length() ? tzCustom : String("UTC0");
  bool tzOk = validTz(newTz);
  String finalSta = sp.length() ? sp : cfg.staPass, finalAp = ap.length() ? ap : cfg.apPass;
  String finalSta2 = sp2.length() ? sp2 : cfg.staPass2;
  IPAddress t;
  bool ccOk = (cc == "01") || (cc.length() == 2 && isAlpha(cc[0]) && isAlpha(cc[1]));
  bool ok = as.length() >= 1 && as.length() <= 32 && ss.length() <= 32 && ss2.length() <= 32 &&
            (!ss2.length() || (finalSta2.length() >= 8 && finalSta2.length() <= 63)) &&
            (!ss.length() || (finalSta.length() >= 8 && finalSta.length() <= 63)) &&
            finalAp.length() >= 8 && finalAp.length() <= 63 &&
            smin >= 0 && smin <= 2 && (mode == 0 || mode == 1) && chan >= 1 && chan <= 13 &&
            proto >= 0 && proto <= 4 && wd >= 0 && wd <= 1440 && validTx(txp) && led >= 0 && led <= 3 &&
            mc >= 1 && mc <= 16 && oct >= 1 && oct <= 254 && t.fromString(d1) && t.fromString(d2) && ccOk &&
            dhcpLease >= 1 && dhcpLease <= 10080 && tzOk;
  if (!ok) {
    page(400, "<div class=wrap><div class=card><p class=w>Invalid input.</p><p class=sm>SSID 1-32 chars, passwords 8-63 chars, valid DNS addresses, channel 1-13.</p><a href=/>Back</a></div></div>");
    return;
  }
  cfg.staSsid2 = ss2; cfg.staPass2 = ss2.length() ? finalSta2 : String("");
  cfg.staSsid = ss; cfg.staPass = finalSta; cfg.staMinSec = smin; cfg.staPmfReq = server.hasArg("sta_pmf");
  cfg.dns1 = d1; cfg.dns2 = d2;
  cfg.apSsid = as; cfg.apPass = finalAp; cfg.apMode = mode; cfg.pmfReq = server.hasArg("pmf_req");
  cfg.hidden = server.hasArg("hidden"); cfg.apChannel = chan; cfg.country = cc; cfg.wifiProtocol = proto;
  cfg.txPower = txp; cfg.maxCli = mc; cfg.apOct = oct; cfg.ledBright = led; cfg.wdMin = wd; cfg.adblock = server.hasArg("adblock");
  cfg.qlog = server.hasArg("qlog"); cfg.mdns = server.hasArg("mdns");
  cfg.dhcpLeaseMin = (uint16_t)dhcpLease;
  cfg.tz = newTz;
  saveCfg();
  page(200, "<div class=wrap><div class=card><p class=ok>Saved. Rebooting...</p>"
            "<p class=sm>Reconnect to the Wi-Fi, then open http://192.168." + String(oct) + ".1/. This page returns by itself.</p></div></div>" + backScript());
  rebootAt = millis() + 700;
}

static void handlePassword() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { redirect("/"); return; }
  String n = server.arg("new1");
  if (!ctEq(kdf(cfg.salt, server.arg("cur")), cfg.hash) || n.length() < 12 || n.length() > 64) {
    page(400, "<div class=wrap><div class=card><p class=w>Wrong current password, or the new one is shorter than 12 characters.</p><a href=/>Back</a></div></div>");
    return;
  }
  cfg.salt = randHex(16); cfg.hash = kdf(cfg.salt, n);
  prefs.putString("salt", cfg.salt); prefs.putString("hash", cfg.hash);
  sid = ""; csrf = "";
  logMsg("Admin password changed");
  page(200, "<div class=wrap><div class=card><p class=ok>Password changed.</p><a href=/>Log in again</a></div></div>");
}

static void handleScanStart() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { server.send(403, "text/plain", "Forbidden"); return; }
  if (WiFi.scanComplete() != WIFI_SCAN_RUNNING) {
    WiFi.scanDelete();
    WiFi.scanNetworks(true, true, false, 200);        // async, include hidden, active, 200 ms/channel
    logMsg("Network scan started");
  }
  server.send(204);
}
static void handleScanResult() {
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  if (!authed(false)) { server.send(401, "application/json", "{}"); return; }
  int n = WiFi.scanComplete();
  String j;
  if (n == WIFI_SCAN_RUNNING) j = "{\"state\":\"running\"}";
  else if (n < 0) j = "{\"state\":\"idle\"}";
  else {
    j = "{\"state\":\"done\",\"list\":[";
    for (int i = 0; i < n && i < 40; i++) {
      if (i) j += ',';
      j += "{\"ssid\":\""; j += jsonEsc(WiFi.SSID(i));
      j += "\",\"rssi\":"; j += WiFi.RSSI(i);
      j += ",\"ch\":"; j += WiFi.channel(i);
      j += ",\"sec\":\""; j += authName((wifi_auth_mode_t)WiFi.encryptionType(i)); j += "\"}";
    }
    j += "]}";
    WiFi.scanDelete();
  }
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", j);
}

static const size_t SPEED_N = 2920;                  // 2 x TCP MSS
static uint8_t* speedBuf = nullptr;                  // random bytes, in PSRAM
static void handleSpeed() {
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  if (!authed(false)) { server.send(401, "text/plain", "Unauthorized"); return; }
  if (!speedBuf) { server.send(503, "text/plain", "Not enough memory"); return; }
  const size_t TOTAL = 3UL * 1024 * 1024;
  server.sendHeader("Cache-Control", "no-store");
  server.setContentLength(TOTAL);
  server.send(200, "application/octet-stream", "");
  size_t sent = 0; uint32_t t0 = millis();
  while (sent < TOTAL && server.client().connected() && millis() - t0 < 30000) {
    size_t nn = min(SPEED_N, TOTAL - sent);
    server.sendContent((const char*)speedBuf, nn);
    sent += nn;
  }
}

static bool otaStarted = false, otaDenied = false, otaFail = false;
static String otaErr;
static void otaUpload() {
  HTTPUpload& up = server.upload();
  if (up.status == UPLOAD_FILE_START) {
    otaStarted = true; otaFail = false; otaErr = "";
    otaDenied = !(fromAp() && authed() && csrfOk());   // csrf token travels in the query string
    if (otaDenied) return;
    otaBusy = true;
    logMsg("Firmware update started: " + up.filename);
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) { otaFail = true; otaErr = Update.errorString(); }
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (!otaDenied && !otaFail && Update.write(up.buf, up.currentSize) != up.currentSize) { otaFail = true; otaErr = Update.errorString(); }
  } else if (up.status == UPLOAD_FILE_END) {
    if (!otaDenied && !otaFail && !Update.end(true)) { otaFail = true; otaErr = Update.errorString(); }
  } else if (up.status == UPLOAD_FILE_ABORTED) {
    if (!otaDenied) Update.abort();
    otaBusy = false;
  }
}
static void otaDone() {
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  curNonce = randHex(8);
  if (!otaStarted) { redirect("/"); return; }
  otaStarted = false;
  if (otaDenied) { otaBusy = false; page(403, "<div class=wrap><div class=card><p class=w>Not allowed. Log in again.</p></div></div>"); return; }
  if (otaFail) {
    otaBusy = false; logMsg("Firmware update FAILED: " + otaErr);
    page(500, "<div class=wrap><div class=card><p class=w>Update failed: " + esc(otaErr) + "</p><a href=/>Back</a></div></div>");
    return;
  }
  logMsg("Firmware update OK, rebooting");
  page(200, "<div class=wrap><div class=card><p class=ok>Firmware flashed. Rebooting...</p><p class=sm>This page returns by itself, usually within 20 seconds.</p></div></div>" + backScript());
  rebootAt = millis() + 1500;
}

static bool blApiGate() {
  if (!gate()) return false;
  if (!authed() || !csrfOk() || !cfg.adblock) { server.send(403, "application/json", "{\"ok\":0}"); return false; }
  return true;
}
static void blJson(const String& extra) {
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", "{\"ok\":1" + extra + "}");
}
static void handleBlBegin() {
  if (!blApiGate()) return;
  if (blSaving) { server.send(409, "application/json", "{\"ok\":0,\"err\":\"still saving the previous list to flash, try again in a minute\"}"); return; }
  if (!blBegin()) { server.send(500, "application/json", String("{\"ok\":0,\"err\":\"") + jsonEsc(blWhy) + "\"}"); return; }
  blJson("");
}
static void handleBlChunk() {
  if (!blApiGate()) return;
  if (!blLoading) { server.send(409, "application/json", "{\"ok\":0}"); return; }
  const String& body = server.arg("plain");
  if (body.length() > 48000) { server.send(413, "application/json", "{\"ok\":0,\"err\":\"chunk too large\"}"); return; }
  if (ESP.getFreeHeap() < 12000 || (psramFound() && ESP.getFreePsram() < 131072)) {   // the page waits a moment and sends this piece again
    static uint32_t lastNote = 0;
    if (millis() - lastNote > 5000) { lastNote = millis(); logMsg("Upload paused, little memory left: " + memNote()); }
    blLastChunk = millis();
    server.send(503, "application/json", String("{\"ok\":0,\"err\":\"not enough memory for the upload: ") + memNote() + "\"}");
    return;
  }
  blParseChunk(body.c_str(), body.length());
  blLastChunk = millis();
  static uint32_t nChunks = 0;
  if ((++nChunks % 25) == 0) logMsg(String("Upload: chunk ") + nChunks + ", " + bl.count + " domains (" + memNote() + ")");
  blJson(String(",\"count\":") + bl.count + ",\"parsed\":" + bl.parsed + ",\"trunc\":" + (bl.truncated ? 1 : 0) + ",\"fl\":" + (bl.flashLimited ? 1 : 0) + ",\"cap\":" + blCapEst);
}
static void handleBlMark() {                                           // end of one list: merge it, report parsed / new / truncated
  if (!blApiGate()) return;
  if (!blLoading) { server.send(409, "application/json", "{\"ok\":0}"); return; }
  blCommitRun();
  blLastChunk = millis();
  logMsg(String("List merged: ") + bl.count + " unique domains so far (" + memNote() + ")");
  blJson(String(",\"count\":") + bl.count + ",\"parsed\":" + bl.parsed + ",\"trunc\":" + (bl.truncated ? 1 : 0) + ",\"fl\":" + (bl.flashLimited ? 1 : 0) + ",\"cap\":" + blCapEst);
}
static void handleBlEnd() {
  if (!blApiGate()) return;
  blFinish();
  uint32_t ts = strtoul(server.arg("ts").c_str(), nullptr, 10);
  if (ts > 1600000000UL && ts < 4100000000UL) { cfg.lastUpd = ts; prefs.putULong("srcTs", ts); }   // browser clock, UTC
  const String& body = server.arg("plain");                            // one status line per source
  cfg.srcStat = (body.length() && body.length() < 1200) ? body : String("");
  prefs.putString("srcSt", cfg.srcStat);
  blJson(String(",\"count\":") + bl.count);
}
static void handleBlAbort() {
  if (!blApiGate()) return;
  blAbort();
  blJson("");
}
static void handleSources() {
  if (!gate()) return;
  if (!authed() || !csrfOk() || !cfg.adblock) { redirect("/"); return; }
  String in = server.arg("sources"), out;
  int n = 0, dropped = 0, i = 0, L = in.length();
  while (i < L) {
    int j = in.indexOf('\n', i);
    if (j < 0) j = L;
    String t = in.substring(i, j);
    i = j + 1;
    t.trim();
    if (!t.length()) continue;
    if (n < 8 && validSrcUrl(t) && out.indexOf(t + "\n") < 0) { out += t; out += '\n'; n++; } else dropped++;
  }
  int ad = server.arg("auto").toInt();
  if (ad != 1 && ad != 3 && ad != 7) ad = 0;
  cfg.sources = withDefaultSrc(out); cfg.autoDays = ad; cfg.srcStat = "";
  prefs.putString("srcs", cfg.sources); prefs.putUChar("autoD", cfg.autoDays); prefs.putString("srcSt", "");
  logMsg(String("Blocklist sources saved: ") + n + " (" + dropped + " invalid or duplicate lines ignored)");
  redirect("/");
}
static void handleBlClear() {
  if (!blApiGate()) return;
  if (blSaving) { server.send(409, "application/json", "{\"ok\":0,\"err\":\"still saving to flash, try again in a minute\"}"); return; }
  blClear();
  blJson("");
}
static void handleAllow() {
  if (!gate()) return;
  if (!authed() || !csrfOk() || !cfg.adblock) { redirect("/"); return; }
  allowParse(server.arg("allow"));
  String out;
  for (int i = 0; i < allowN; i++) { out += allowArr[i]; out += '\n'; }
  cfg.allow = out;
  prefs.putString("allow", cfg.allow);
  logMsg(String("Allowlist updated (") + allowN + " entries)");
  redirect("/");
}

static void handleBlPause() {
  if (!blApiGate()) return;
  int m = server.arg("min").toInt();
  if (m > 0 && m <= 1440) {
    blPauseUntil = millis() + (uint32_t)m * 60000UL;
    if (!blPauseUntil) blPauseUntil = 1;
    logMsg(String("Ad blocking paused for ") + m + " min");
  } else { blPauseUntil = 0; logMsg("Ad blocking resumed"); }
  blJson("");
}
static void handleRecords() {
  if (!gate()) return;
  if (!authed() || !csrfOk() || !cfg.adblock) { redirect("/"); return; }
  recordsParse(server.arg("records"));
  String out;
  for (int i = 0; i < lrecN - 1; i++) { out += lrec[i].name; out += ' '; out += IPAddress(lrec[i].ip).toString(); out += '\n'; }
  cfg.records = out;
  prefs.putString("recs", cfg.records);
  logMsg(String("Local DNS records updated (") + (lrecN - 1) + " entries)");
  redirect("/");
}

static void kickDisallowed() {                                         // disconnect connected devices the filter no longer allows
  wifi_sta_list_t sl; memset(&sl, 0, sizeof(sl));
  if (esp_wifi_ap_get_sta_list(&sl) != ESP_OK) return;
  for (int i = 0; i < sl.num; i++) {
    if (macAllowed(sl.sta[i].mac)) continue;
    uint16_t aid = 0;
    if (esp_wifi_ap_get_sta_aid(sl.sta[i].mac, &aid) == ESP_OK) esp_wifi_deauth_sta(aid);
  }
}
static bool requesterMac(uint8_t* mac) {                               // MAC of the device that is using the dashboard right now
  IPAddress rip = server.client().remoteIP();
  return macOfIp((uint32_t)rip, mac);
}
static String macLabelClean(String t) {
  t.trim();
  String o;
  for (size_t i = 0; i < t.length() && o.length() < 32; i++) {
    char c = t[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '.' || c == '_' || c == '-') o += c;
  }
  return o;
}
static void handleMacs() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { redirect("/"); return; }
  int mode = server.arg("mode").toInt();
  if (mode < 0 || mode > 2) mode = 0;
  String in = server.arg("macs"), out;
  uint8_t pm[32][6]; int n = 0, i = 0, L = in.length();
  while (i < L && n < 32) {
    int j = in.indexOf('\n', i);
    if (j < 0) j = L;
    String t = in.substring(i, j);
    i = j + 1;
    t.trim();
    if (!macFromStr(t, pm[n])) continue;
    String lab = t.length() > 17 ? macLabelClean(t.substring(17)) : String("");
    out += macToStr(pm[n]);
    if (lab.length()) { out += ' '; out += lab; }
    out += '\n';
    n++;
  }
  uint8_t me[6];
  if (requesterMac(me)) {                                              // never lock the admin out of the dashboard
    bool listed = false;
    for (int k = 0; k < n; k++) if (!memcmp(pm[k], me, 6)) listed = true;
    if ((mode == 1 && listed) || (mode == 2 && !listed)) {
      page(400, "<div class=wrap><div class=card><p class=w>That setting would disconnect the device you are using right now.</p>"
                "<p class=sm>Add this device to the allowed list, or remove it from the blocked list.</p><a href=/>Back</a></div></div>");
      return;
    }
  }
  cfg.macMode = mode; cfg.macs = out;
  prefs.putUChar("macMode", cfg.macMode); prefs.putString("macs", cfg.macs);
  macListParse(cfg.macs);
  kickDisallowed();
  logMsg(String("Device access saved: mode ") + mode + ", " + n + " entries");
  redirect("/");
}
static void handleMacApi() {                                           // "Block" button in the client table
  if (!gate()) return;
  if (!authed() || !csrfOk()) { server.send(403, "application/json", "{\"ok\":0}"); return; }
  uint8_t m[6];
  if (!macFromStr(server.arg("mac"), m)) { server.send(400, "application/json", "{\"ok\":0,\"err\":\"invalid MAC\"}"); return; }
  uint8_t me[6];
  if (requesterMac(me) && !memcmp(me, m, 6)) { server.send(409, "application/json", "{\"ok\":0,\"err\":\"that is the device you are using\"}"); return; }
  String label = macLabelClean(server.arg("name"));
  String out; int i = 0, L = cfg.macs.length();
  while (i < L) {                                                      // drop an existing line for this MAC
    int j = cfg.macs.indexOf('\n', i);
    if (j < 0) j = L;
    String t = cfg.macs.substring(i, j);
    i = j + 1;
    uint8_t x[6];
    if (macFromStr(t, x) && !memcmp(x, m, 6)) continue;
    if (t.length()) { out += t; out += '\n'; }
  }
  if (cfg.macMode != 2) {                                              // block list: add it (allow-only mode: removing = blocking)
    out += macToStr(m);
    if (label.length()) { out += ' '; out += label; }
    out += '\n';
    if (cfg.macMode == 0) cfg.macMode = 1;
  }
  cfg.macs = out;
  prefs.putUChar("macMode", cfg.macMode); prefs.putString("macs", cfg.macs);
  macListParse(cfg.macs);
  kickDisallowed();
  logMsg(String("Device blocked: ") + macToStr(m));
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", "{\"ok\":1}");
}
static void kickStaticChanged() {                                      // devices whose reserved address differs from the one they use
  wifi_sta_list_t sl; memset(&sl, 0, sizeof(sl));
  if (esp_wifi_ap_get_sta_list(&sl) != ESP_OK) return;
  for (int i = 0; i < sl.num; i++) {
    uint32_t want = staticIpOf(sl.sta[i].mac), lip = 0; char nm[32];
    if (!want) continue;
    leaseLookup(sl.sta[i].mac, &lip, nm);
    uint16_t aid = 0;
    if (lip && lip != want && esp_wifi_ap_get_sta_aid(sl.sta[i].mac, &aid) == ESP_OK) esp_wifi_deauth_sta(aid);
  }
}
static void handleStatic() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { redirect("/"); return; }
  String err;
  int n = staticParse(server.arg("statics"), true, &err);
  if (n < 0) {
    page(400, "<div class=wrap><div class=card><p class=w>Not saved. " + esc(err) + "</p><a href=/>Back</a></div></div>");
    return;
  }
  cfg.statics = staticText(n);
  prefs.putString("statics", cfg.statics);
  staticCommit(n);
  kickStaticChanged();
  logMsg(String("Static DHCP saved: ") + n + " devices");
  redirect("/");
}
static void handleStaticApi() {                                        // "Fix IP" / "Unfix" button in the client table
  if (!gate()) return;
  if (!authed() || !csrfOk()) { server.send(403, "application/json", "{\"ok\":0}"); return; }
  uint8_t m[6];
  if (!macFromStr(server.arg("mac"), m)) { server.send(400, "application/json", "{\"ok\":0,\"err\":\"invalid MAC\"}"); return; }
  int n = staticParse(cfg.statics, false, nullptr);
  if (n < 0) n = 0;
  int at = -1;
  for (int i = 0; i < n; i++) if (!memcmp(stWork[i].mac, m, 6)) { at = i; break; }
  uint32_t newIp = 0;
  if (server.hasArg("del")) {
    if (at < 0) { server.send(404, "application/json", "{\"ok\":0,\"err\":\"not fixed\"}"); return; }
    for (int i = at; i < n - 1; i++) stWork[i] = stWork[i + 1];
    n--;
  } else {
    if (at >= 0) newIp = stWork[at].ip;
    else {
      if (n >= STATIC_MAX) { server.send(409, "application/json", "{\"ok\":0,\"err\":\"list is full\"}"); return; }
      uint32_t lip = 0; char nm[32]; leaseLookup(m, &lip, nm);
      IPAddress cand(lip);
      bool used = false;
      if (lip && staticIpOk(cand)) { for (int i = 0; i < n; i++) if (stWork[i].ip == lip) used = true; if (!used) newIp = lip; }
      for (int h = STATIC_MIN_HOST; !newIp && h <= 254; h++) {         // first free address from .50 up
        IPAddress c(192, 168, cfg.apOct, h);
        bool u = false;
        for (int i = 0; i < n; i++) if (stWork[i].ip == (uint32_t)c) u = true;
        uint8_t other[6];
        if (!u && !macOfIp((uint32_t)c, other)) newIp = (uint32_t)c;
      }
      if (!newIp) { server.send(409, "application/json", "{\"ok\":0,\"err\":\"no free address\"}"); return; }
      memset(&stWork[n], 0, sizeof(StEntry));
      memcpy(stWork[n].mac, m, 6); stWork[n].ip = newIp;
      staticLabel(server.arg("name"), stWork[n].lab);
      n++;
    }
  }
  cfg.statics = staticText(n);
  prefs.putString("statics", cfg.statics);
  staticCommit(n);
  kickStaticChanged();
  logMsg(String(newIp ? "Static DHCP set: " : "Static DHCP removed: ") + macToStr(m));
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", String("{\"ok\":1,\"ip\":\"") + (newIp ? IPAddress(newIp).toString() : String("")) + "\"}");
}
static void handleKnown() {                                            // every device the router has seen (also offline ones)
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  if (!authed(false)) { server.send(401, "application/json", "{}"); return; }
  Lease tmp[LEASE_N];
  portENTER_CRITICAL(&leaseMux); memcpy(tmp, leases, sizeof(tmp)); portEXIT_CRITICAL(&leaseMux);
  wifi_sta_list_t sl; memset(&sl, 0, sizeof(sl));
  esp_wifi_ap_get_sta_list(&sl);
  String j = "{\"list\":[";
  int cnt = 0;
  for (int i = 0; i < LEASE_N; i++) {
    if (macIsZero(tmp[i].mac)) continue;
    bool on = false;
    for (int k = 0; k < sl.num; k++) if (!memcmp(sl.sta[k].mac, tmp[i].mac, 6)) on = true;
    uint32_t sip = staticIpOf(tmp[i].mac);
    uint8_t t = tmp[i].dt ? tmp[i].dt : (isEspMac(tmp[i].mac) ? 4 : 0);
    if (cnt++) j += ',';
    j += "{\"mac\":\""; j += macToStr(tmp[i].mac); j += "\",\"ip\":\""; j += tmp[i].ip ? IPAddress(tmp[i].ip).toString() : String("");
    j += "\",\"name\":\""; j += jsonEsc(String(tmp[i].name)); j += "\",\"t\":"; j += t;
    { const char* nk = nickOf(tmp[i].mac); if (nk) { j += ",\"nk\":\""; j += jsonEsc(String(nk)); j += "\""; } }
    j += ",\"pm\":"; j += (tmp[i].mac[0] & 2) ? 1 : 0; j += ",\"on\":"; j += on ? 1 : 0; j += ",\"st\":"; j += sip ? 1 : 0; j += "}";
  }
  j += "]}";
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", j);
}

// ---- console: the same commands as a serial shell, in the dashboard ----
static String cliEsc(const String& s) {
  String o;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if (c == '\n') o += "\\n";
    else if ((uint8_t)c < 0x20) o += ' ';
    else o += c;
  }
  return o;
}
static const char* devTypeName(uint8_t t) { return t == 1 ? "Android" : t == 2 ? "Windows" : t == 3 ? "Linux/embedded" : t == 4 ? "ESP device" : ""; }
static String cliExec(String line) {
  line.trim();
  String cmd = line, arg;
  int sp = line.indexOf(' ');
  if (sp > 0) { cmd = line.substring(0, sp); arg = line.substring(sp + 1); arg.trim(); }
  cmd.toLowerCase();
  String o;
  if (cmd == "help" || cmd == "?") {
    o = "help                      this list\nstatus                    uptime, upstream, memory, NAT, VPN\nclients                   connected devices\n"
        "known                     every device seen (also offline)\nstatic [list]             fixed addresses\nstatic add MAC IP [name]  reserve an address\n"
        "static del MAC            remove a reservation\nwifi                      channel, bandwidth, power\nheap                      memory\n"
        "log [n]                   last log lines\nfwd                       port forwards\nmac                       MAC filter\n"
        "nick [MAC name]           device names (blank name removes)\nsched [add MAC HH:MM-HH:MM | del MAC]  schedule blocking\n"
        "dns HOST                  look a name up\nreboot                    restart the router";
  } else if (cmd == "status" || cmd == "uptime") {
    uint32_t u = millis() / 1000;
    o = String("uptime    ") + u / 86400 + "d " + (u / 3600) % 24 + "h " + (u / 60) % 60 + "m\nupstream  " + (staUp ? WiFi.SSID() + " (" + WiFi.localIP().toString() + ", " + WiFi.RSSI() + " dBm)" : String("down")) +
        "\nNAT       " + (natDone ? "active" : "inactive") + "\nclients   " + WiFi.softAPgetStationNum() + "\nheap      " + ESP.getFreeHeap() / 1024 + " KB free\nPSRAM     " +
        ESP.getFreePsram() / 1024 + " KB free\nVPN       " + vpnStatusText();
  } else if (cmd == "heap") {
    o = String("heap  ") + ESP.getFreeHeap() / 1024 + " KB free, minimum " + ESP.getMinFreeHeap() / 1024 + " KB\nPSRAM " + ESP.getFreePsram() / 1024 + " KB free";
  } else if (cmd == "wifi") {
    uint8_t pc = 0; wifi_second_chan_t sc; esp_wifi_get_channel(&pc, &sc);
    wifi_bandwidth_t ab = WIFI_BW_HT20; esp_wifi_get_bandwidth(WIFI_IF_AP, &ab);
    int8_t tq = 0; esp_wifi_get_max_tx_power(&tq);
    o = String("channel   ") + pc + (sc == WIFI_SECOND_CHAN_ABOVE ? " (+)" : sc == WIFI_SECOND_CHAN_BELOW ? " (-)" : "") + "\nbandwidth " + (ab == WIFI_BW_HT40 ? "40 MHz allowed" : "20 MHz") +
        "\ntx power  " + String(tq / 4.0f, 1) + " dBm\nAP        " + cfg.apSsid + " (max " + cfg.maxCli + " clients)";
  } else if (cmd == "clients" || cmd == "known") {
    Lease tmp[LEASE_N];
    portENTER_CRITICAL(&leaseMux); memcpy(tmp, leases, sizeof(tmp)); portEXIT_CRITICAL(&leaseMux);
    wifi_sta_list_t sl; memset(&sl, 0, sizeof(sl)); esp_wifi_ap_get_sta_list(&sl);
    bool all = cmd == "known";
    int n = 0;
    for (int i = 0; i < LEASE_N; i++) {
      if (macIsZero(tmp[i].mac)) continue;
      int rssi = 0; bool on = false;
      for (int k = 0; k < sl.num; k++) if (!memcmp(sl.sta[k].mac, tmp[i].mac, 6)) { on = true; rssi = sl.sta[k].rssi; }
      if (!all && !on) continue;
      uint8_t t = tmp[i].dt ? tmp[i].dt : (isEspMac(tmp[i].mac) ? 4 : 0);
      o += macToStr(tmp[i].mac) + "  " + (tmp[i].ip ? IPAddress(tmp[i].ip).toString() : String("-")) + "  " + (tmp[i].name[0] ? String(tmp[i].name) : String("(no name)"));
      if (t) { o += "  ["; o += devTypeName(t); o += "]"; }
      if (tmp[i].mac[0] & 2) o += "  [private MAC]";
      if (staticIpOf(tmp[i].mac)) o += "  [fixed]";
      if (on) { o += "  "; o += rssi; o += " dBm"; } else o += "  offline";
      o += "\n"; n++;
    }
    if (!n) o = "none";
  } else if (cmd == "static") {
    String a2 = arg, sub = arg;
    int s2 = arg.indexOf(' ');
    if (s2 > 0) { sub = arg.substring(0, s2); a2 = arg.substring(s2 + 1); a2.trim(); } else a2 = "";
    sub.toLowerCase();
    if (!arg.length() || sub == "list") {
      o = cfg.statics.length() ? cfg.statics : String("no fixed addresses");
    } else if (sub == "add") {
      String err;
      int n = staticParse(cfg.statics + a2 + "\n", true, &err);
      if (n < 0) o = String("not saved: ") + err;
      else { cfg.statics = staticText(n); prefs.putString("statics", cfg.statics); staticCommit(n); kickStaticChanged(); o = "saved"; }
    } else if (sub == "del") {
      uint8_t m[6];
      if (!macFromStr(a2, m)) o = "usage: static del AA:BB:CC:DD:EE:FF";
      else {
        int n = staticParse(cfg.statics, false, nullptr), k = 0;
        if (n < 0) n = 0;
        for (int i = 0; i < n; i++) if (memcmp(stWork[i].mac, m, 6)) stWork[k++] = stWork[i];
        if (k == n) o = "not found";
        else { cfg.statics = staticText(k); prefs.putString("statics", cfg.statics); staticCommit(k); o = "removed"; }
      }
    } else o = "usage: static [list] | static add MAC IP [name] | static del MAC";
  } else if (cmd == "nick") {
    String sub = arg, rest = "";
    int s2 = arg.indexOf(' ');
    if (s2 > 0) { sub = arg.substring(0, s2); rest = arg.substring(s2 + 1); rest.trim(); }
    uint8_t m[6];
    if (!arg.length()) o = cfg.nicks.length() ? cfg.nicks : String("no device names");
    else if (macFromStr(sub, m)) o = nickSet(m, rest) ? String(rest.length() ? "saved" : "removed") : String("list full");
    else o = "usage: nick | nick AA:BB:CC:DD:EE:FF name";
  } else if (cmd == "sched") {
    String sub = arg, rest = "";
    int s2 = arg.indexOf(' ');
    if (s2 > 0) { sub = arg.substring(0, s2); rest = arg.substring(s2 + 1); rest.trim(); }
    String subL = sub; subL.toLowerCase();
    if (!arg.length() || subL == "list") o = cfg.sched.length() ? cfg.sched : String("no schedules");
    else if (subL == "add") {
      String err; int n = schParse(cfg.sched + rest + "\n", &err);
      uint8_t me[6];
      if (n < 0) o = String("not saved: ") + err;
      else if (requesterMac(me) && schBlockedBy(me, true, n)) o = "not saved: this would disconnect the device you are using";
      else { schCommit(n); cfg.sched = schText(n); prefs.putString("sched", cfg.sched); kickDisallowed(); o = "saved"; }
    } else if (subL == "del") {
      uint8_t m[6];
      if (!macFromStr(rest, m)) o = "usage: sched del AA:BB:CC:DD:EE:FF";
      else {
        int n = schParse(cfg.sched, nullptr), k = 0;
        if (n < 0) n = 0;
        for (int i = 0; i < n; i++) if (memcmp(schW[i].mac, m, 6)) schW[k++] = schW[i];
        if (k == n) o = "not found";
        else { schCommit(k); cfg.sched = schText(k); prefs.putString("sched", cfg.sched); o = "removed"; }
      }
    } else o = "usage: sched | sched add MAC HH:MM-HH:MM | sched del MAC";
  } else if (cmd == "log") {
    int n = arg.toInt(); if (n < 1 || n > LOGN) n = 12;
    if (logMtx) xSemaphoreTake(logMtx, portMAX_DELAY);
    for (int i = logCount > n ? logCount - n : 0; i < logCount; i++) { o += logRing[(logHead - logCount + i + LOGN * 2) % LOGN]; o += "\n"; }
    if (logMtx) xSemaphoreGive(logMtx);
  } else if (cmd == "fwd") {
    for (int i = 0; i < fwdN; i++) if (fwdRules[i].used) o += String(fwdRules[i].proto == 6 ? "tcp " : "udp ") + fwdRules[i].extPort + " -> " + IPAddress(fwdRules[i].intIp).toString() + ":" + fwdRules[i].intPort + "\n";
    if (!o.length()) o = "no port forwards";
  } else if (cmd == "mac") {
    o = String("mode ") + (cfg.macMode == 0 ? "off" : cfg.macMode == 1 ? "block the listed devices" : "only allow the listed devices") + "\n" + (cfg.macs.length() ? cfg.macs : String("(empty list)"));
  } else if (cmd == "dns") {
    if (!arg.length() || arg.length() > 100) o = "usage: dns example.com";
    else { IPAddress ip; o = WiFi.hostByName(arg.c_str(), ip) == 1 ? arg + " = " + ip.toString() : String("lookup failed"); }
  } else if (cmd == "reboot") {
    rebootAt = millis() + 1500; o = "rebooting...";
  } else if (cmd.length()) {
    o = String("unknown command '") + cmd + "', type help";
  }
  if (o.length() > 3000) o = o.substring(0, 3000) + "\n...";
  return o;
}
static void handleCli() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { server.send(403, "application/json", "{\"ok\":0}"); return; }
  String line = server.arg("cmd");
  if (line.length() > 160) { server.send(400, "application/json", "{\"ok\":0,\"out\":\"too long\"}"); return; }
  String out = cliExec(line);
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", String("{\"ok\":1,\"out\":\"") + cliEsc(out) + "\"}");
}
static void handleQlog() {
  if (!fromAp()) { server.send(403, "text/plain", "Forbidden"); return; }
  if (!authed(false) || !cfg.adblock || !cfg.qlog || !qlog) { server.send(401, "application/json", "{}"); return; }
  String j; j.reserve(9000);
  j += "{\"now\":"; j += millis() / 1000; j += ",\"list\":[";
  int cnt = qCnt, shown = 0;
  for (int k = 0; k < cnt && shown < 120; k++) {                       // newest first
    QEnt e;
    portENTER_CRITICAL(&qMux);
    int idx = ((int)qHead - 1 - k + QN * 2) % QN;
    e = qlog[idx];
    portEXIT_CRITICAL(&qMux);
    if (shown) j += ',';
    j += "{\"t\":"; j += e.t; j += ",\"ip\":\""; j += IPAddress(e.ip).toString();
    j += "\",\"n\":\""; j += jsonEsc(String(e.name)); j += "\",\"q\":"; j += e.qt; j += ",\"c\":"; j += e.code; j += "}";
    shown++;
  }
  j += "]}";
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", j);
}
static void handleQlogClear() {
  if (!blApiGate()) return;
  portENTER_CRITICAL(&qMux); qHead = 0; qCnt = 0; portEXIT_CRITICAL(&qMux);
  blJson("");
}
// ---- nicknames, schedules, backup, Wi-Fi QR ----
static void handleNick() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { server.send(403, "application/json", "{\"ok\":0}"); return; }
  uint8_t m[6];
  if (!macFromStr(server.arg("mac"), m)) { server.send(400, "application/json", "{\"ok\":0,\"err\":\"invalid MAC\"}"); return; }
  bool good = nickSet(m, server.arg("name"));
  curNonce = randHex(8);
  secHeaders();
  if (good) server.send(200, "application/json", "{\"ok\":1}");
  else server.send(409, "application/json", "{\"ok\":0,\"err\":\"name list is full (32)\"}");
}
static void handleSched() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { redirect("/"); return; }
  String err;
  int n = schParse(server.arg("sched"), &err);
  if (n < 0) { page(400, "<div class=wrap><div class=card><p class=w>Not saved: " + esc(err) + "</p><a href=/>Back</a></div></div>"); return; }
  uint8_t me[6];
  if (requesterMac(me) && schBlockedBy(me, true, n)) {
    page(400, "<div class=wrap><div class=card><p class=w>That schedule would disconnect the device you are using right now.</p><a href=/>Back</a></div></div>");
    return;
  }
  schCommit(n);
  cfg.sched = schText(n);
  prefs.putString("sched", cfg.sched);
  kickDisallowed();
  logMsg(String("Schedule saved: ") + n + " rules");
  redirect("/");
}
static void handleBackup() {
  if (!gate()) return;
  if (!authed()) { redirect("/"); return; }
  String o = "# Gatekeeper S3 backup v1\n# no passwords or keys are stored in this file\n";
  o += "[macmode]\n"; o += String(cfg.macMode); o += "\n";
  o += "[macs]\n"; o += cfg.macs;
  o += "[statics]\n"; o += cfg.statics;
  o += "[nicks]\n"; o += cfg.nicks;
  o += "[sched]\n"; o += cfg.sched;
  o += "[sources]\n"; o += cfg.sources;
  o += "[autodays]\n"; o += String(cfg.autoDays); o += "\n";
  o += "[fwd]\n"; o += fwdRulesToString();
  o += "[end]\n";
  secHeaders();
  server.sendHeader("Content-Disposition", "attachment; filename=\"gatekeeper-s3-backup.txt\"");
  server.send(200, "text/plain", o);
}
static bool secGet(const String& d, const char* name, String* out) {   // text of one [section]
  String tag = String("[") + name + "]\n";
  int i = d.indexOf(tag);
  if (i < 0) return false;
  i += tag.length();
  int k = d.indexOf("\n[", i - 1);
  int j = k < 0 ? (int)d.length() : k + 1;
  *out = d.substring(i, j);
  return true;
}
static void handleRestore() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { server.send(403, "application/json", "{\"ok\":0}"); return; }
  String d = server.arg("data");
  d.replace("\r", "");
  curNonce = randHex(8);
  secHeaders();
  if (d.length() > 20000 || d.indexOf("# Gatekeeper S3 backup") != 0) { server.send(400, "application/json", "{\"ok\":0,\"msg\":\"Not a Gatekeeper S3 backup file\"}"); return; }
  String done, bad, a, b2;
  uint8_t me[6]; bool haveMe = requesterMac(me);
  if (secGet(d, "macmode", &a) && secGet(d, "macs", &b2)) {            // device filter
    int mode = a.toInt();
    String out; int n = 0; bool meListed = false;
    int i = 0, L = b2.length();
    while (i < L && n < 32) {
      int j = b2.indexOf('\n', i);
      if (j < 0) j = L;
      String t = b2.substring(i, j);
      i = j + 1;
      t.trim();
      uint8_t m[6];
      if (!macFromStr(t, m)) continue;
      String lab = t.length() > 17 ? macLabelClean(t.substring(17)) : String("");
      out += macToStr(m); if (lab.length()) { out += ' '; out += lab; } out += '\n';
      if (haveMe && !memcmp(m, me, 6)) meListed = true;
      n++;
    }
    if (mode < 0 || mode > 2) bad += "device filter (bad mode); ";
    else if (haveMe && ((mode == 1 && meListed) || (mode == 2 && !meListed))) bad += "device filter (would lock out this device); ";
    else {
      cfg.macMode = mode; cfg.macs = out;
      prefs.putUChar("macMode", cfg.macMode); prefs.putString("macs", cfg.macs);
      macListParse(cfg.macs); kickDisallowed(); done += "device filter; ";
    }
  }
  if (secGet(d, "statics", &a)) {
    String err; int n = staticParse(a, true, &err);
    if (n < 0) bad += "fixed IPs (" + err + "); ";
    else { cfg.statics = staticText(n); prefs.putString("statics", cfg.statics); staticCommit(n); kickStaticChanged(); done += "fixed IPs; "; }
  }
  if (secGet(d, "nicks", &a)) {
    nickParse(a); cfg.nicks = nickText(); prefs.putString("nicks", cfg.nicks); done += "device names; ";
  }
  if (secGet(d, "sched", &a)) {
    String err; int n = schParse(a, &err);
    if (n < 0) bad += "schedule (" + err + "); ";
    else if (haveMe && schBlockedBy(me, true, n)) bad += "schedule (would disconnect this device now); ";
    else { schCommit(n); cfg.sched = schText(n); prefs.putString("sched", cfg.sched); kickDisallowed(); done += "schedule; "; }
  }
  if (secGet(d, "sources", &a)) {
    String out; int n = 0, i = 0, L = a.length();
    while (i < L) {
      int j = a.indexOf('\n', i);
      if (j < 0) j = L;
      String t = a.substring(i, j);
      i = j + 1;
      t.trim();
      if (t.length() && n < 8 && validSrcUrl(t) && out.indexOf(t + "\n") < 0) { out += t; out += '\n'; n++; }
    }
    cfg.sources = withDefaultSrc(out); cfg.srcStat = "";
    prefs.putString("srcs", cfg.sources); prefs.putString("srcSt", ""); done += "blocklist sources; ";
  }
  if (secGet(d, "autodays", &a)) {
    int ad = a.toInt();
    if (ad != 1 && ad != 3 && ad != 7) ad = 0;
    cfg.autoDays = ad; prefs.putUChar("autoD", cfg.autoDays); done += "auto-update; ";
  }
  if (secGet(d, "fwd", &a)) {
    fwdRulesParse(a); prefs.putString("fwd", fwdRulesToString()); fwdApply(); done += "port forwards; ";
  }
  logMsg(String("Backup restored: ") + done);
  String msg = String("Restored: ") + (done.length() ? done : String("nothing")) + (bad.length() ? String(" Skipped: ") + bad : String(""));
  server.send(200, "application/json", String("{\"ok\":1,\"msg\":\"") + jsonEsc(msg) + "\"}");
}
static void handleWifiQr() {
  if (!gate()) return;
  if (!authed()) { server.send(401, "application/json", "{}"); return; }
  String j = String("{\"ssid\":\"") + jsonEsc(cfg.apSsid) + "\",\"pass\":\"" + jsonEsc(cfg.apPass) + "\",\"sec\":\"" + (cfg.apMode == 0 ? "SAE" : "WPA") +
             "\",\"hid\":" + (cfg.hidden ? 1 : 0) + "}";
  curNonce = randHex(8);
  secHeaders();
  server.send(200, "application/json", j);
}

static void handleFwd() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { redirect("/"); return; }
  fwdRulesParse(server.arg("fwd_rules"));
  prefs.putString("fwd", fwdRulesToString());
  fwdApply();
  logMsg(String("Port forwarding saved: ") + fwdN + " rules");
  redirect("/");
}

static bool isB64Key(const String& k) {                                // WireGuard keys: 44 base64 characters ending in '='
  if (k.length() != 44 || k[43] != '=') return false;
  for (int i = 0; i < 43; i++) {
    char c = k[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/')) return false;
  }
  return true;
}
static void handleVpn() {
  if (!gate()) return;
  if (!authed() || !csrfOk()) { redirect("/"); return; }
#if ENABLE_WIREGUARD
  String key = server.arg("vkey"), pub = server.arg("vpub"), ep = server.arg("vep"), ip = server.arg("vip");
  int port = server.arg("vport").toInt();
  bool en = server.hasArg("ven");
  key.trim(); pub.trim(); ep.trim(); ip.trim();
  String finalKey = key.length() ? key : cfg.vpnKey;
  IPAddress t;
  bool epOk = ep.length() >= 1 && ep.length() <= 100;
  for (size_t i = 0; i < ep.length(); i++) {
    char c = ep[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) epOk = false;
  }
  bool ok = !en || (isB64Key(finalKey) && isB64Key(pub) && epOk && port >= 1 && port <= 65535 && t.fromString(ip));
  if (!ok) {
    page(400, "<div class=wrap><div class=card><p class=w>Invalid VPN settings.</p>"
              "<p class=sm>Keys are 44 characters ending in =, the server address is a host name or IPv4 address, the tunnel IP an IPv4 address.</p><a href=/>Back</a></div></div>");
    return;
  }
  cfg.vpn = en; cfg.vpnKey = finalKey; cfg.vpnPeerKey = pub; cfg.vpnEndpoint = ep;
  cfg.vpnPort = (uint16_t)(port > 0 && port < 65536 ? port : 51820); cfg.vpnIp = ip.length() ? ip : String("10.0.0.2");
  saveCfg();
  page(200, "<div class=wrap><div class=card><p class=ok>VPN settings saved. Rebooting...</p></div></div>" + backScript());
  rebootAt = millis() + 1500;
#else
  page(400, "<div class=wrap><div class=card><p class=w>VPN support is not compiled in.</p></div></div>");
#endif
}

static void handleLogout()  { if (!gate()) return; if (authed() && csrfOk()) { sid = ""; csrf = ""; } redirect("/"); }
static void handleReboot()  { if (!gate()) return; if (authed() && csrfOk()) { page(200, "<div class=wrap><div class=card><p>Rebooting...</p></div></div>" + backScript()); rebootAt = millis() + 800; } else redirect("/"); }
static void handleFactory() { if (!gate()) return; if (authed() && csrfOk()) { page(200, "<div class=wrap><div class=card><p>Resetting...</p></div></div>"); delay(300); factoryReset(); } else redirect("/"); }

// ------------------------------------------------------------------ main
// One task runs the web server AND the housekeeping (flash saves, blocklist loading, watchdog). Everything that
// touches the blocklist, the preferences or the cache therefore happens in a single thread - no locking races.
// Core 1 keeps core 0 free for the Wi-Fi driver and the lwIP stack (best for throughput). Set to 0 to share core 0.
#ifndef WEB_TASK_CORE
#define WEB_TASK_CORE 1
#endif
static void maintenance();
static void webTask(void*) {
  for (;;) {
    server.handleClient();
    maintenance();
    vTaskDelay(pdMS_TO_TICKS(5));                      // polling faster only burns CPU time
  }
}

void setup() {
  Serial.begin(115200);
#if ARDUINO_USB_CDC_ON_BOOT
  Serial0.begin(115200);
#endif
  delay(500);
  logMtx = xSemaphoreCreateMutex();
  {
    esp_reset_reason_t rr = esp_reset_reason();
    const char* rn = rr == ESP_RST_POWERON ? "power-on" : rr == ESP_RST_SW ? "software reboot" : rr == ESP_RST_PANIC ? "CRASH (panic)" :
                     rr == ESP_RST_INT_WDT ? "CRASH (interrupt watchdog)" : rr == ESP_RST_TASK_WDT ? "CRASH (task watchdog)" :
                     rr == ESP_RST_WDT ? "CRASH (watchdog)" : rr == ESP_RST_BROWNOUT ? "BROWNOUT (power supply too weak)" : "other";
    if (rr != ESP_RST_POWERON && dbgMagic == 0xB10CB10CUL && dbgPhase) {
      sPrintf("Previous run ended in blocklist phase %u (1 parse, 2 sort/merge, 3 size pass, 4 flash write, 5 switch-over), reset reason: %s\n", (unsigned)dbgPhase, rn);
      lastResetNote = String("Last reset: ") + rn + ", while the blocklist code was in phase " + dbgPhase + " (1 parse, 2 sort/merge, 3 size pass, 4 flash write, 5 switch-over)";
    } else if (rr != ESP_RST_POWERON && rr != ESP_RST_SW) {
      sPrintf("Reset reason: %s\n", rn);
      lastResetNote = String("Last reset: ") + rn;
    }
    if (rr == ESP_RST_POWERON) dbgMagic = 0;
    dbgPhase = 0;
  }

  rgb.begin();
  rgb.setBrightness(40);
  rgb.setPixelColor(0, rgb.Color(80, 0, 80));          // purple = booting
  rgb.show();

  pinMode(RESET_PIN, INPUT_PULLUP);
  loadCfg();
  cfg.sources = withDefaultSrc(cfg.sources);
  fwdRulesParse(prefs.getString("fwd", ""));
  macListParse(cfg.macs);
  staticLoad();
  nickParse(cfg.nicks);
  schedLoad();
  leasesLoad();

  setCpuFrequencyMhz(240);                             // full speed for NAT forwarding
  speedBuf = (uint8_t*)blAlloc(SPEED_N);
  if (speedBuf) esp_fill_random(speedBuf, SPEED_N);    // incompressible payload for the speed test
  WiFi.persistent(false);
  WiFi.setAutoReconnect(false);                        // reconnects are handled below with backoff
  WiFi.onEvent(onWiFiEvent);
#if defined(CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER)
  WiFi.useStaticBuffers(true);                         // tuned build: use the buffer counts of its sdkconfig. Arduino otherwise forces 4 RX / 32 TX buffers
#endif
  WiFi.mode(WIFI_AP_STA);
  esp_wifi_set_country_code(cfg.country.c_str(), true);
  sPrintln("\nGatekeeper S3 v" GK_VERSION);
  sPrintln("Serial commands: help, status, wifi, newpass");
  if (cfg.mdns && MDNS.begin("gatekeeper")) logMsg("mDNS name: gatekeeper.local");

  startAp();
  adblockInit();                                       // DNS must listen before DHCP starts handing it out
  applyPerformanceTunings();
  if (setupMode) enableNatAndDns();                    // setup: DHCP hands out this router as DNS so the portal opens by itself
  startSta();
  installHooks();

  xTaskCreatePinnedToCore(ledTask, "led", 4096, NULL, 1, NULL, 1);

  const char* keys[] = {"Cookie"};
  server.collectHeaders(keys, 1);
  server.on("/", HTTP_GET, handleRoot);
  server.on("/api/stats", HTTP_GET, handleStats);
  server.on("/login", HTTP_POST, handleLogin);
  server.on("/setup/save", HTTP_POST, handleSetupSave);
  server.on("/api/setup", HTTP_GET, handleSetupState);
  server.on("/save", HTTP_POST, handleSave);
  server.on("/password", HTTP_POST, handlePassword);
  server.on("/scan", HTTP_POST, handleScanStart);
  server.on("/api/scan", HTTP_GET, handleScanResult);
  server.on("/api/speed", HTTP_GET, handleSpeed);
  server.on("/update", HTTP_POST, otaDone, otaUpload);
  server.on("/api/bl/begin", HTTP_POST, handleBlBegin);
  server.on("/api/bl/chunk", HTTP_POST, handleBlChunk);
  server.on("/api/bl/mark", HTTP_POST, handleBlMark);
  server.on("/api/bl/end", HTTP_POST, handleBlEnd);
  server.on("/api/bl/clear", HTTP_POST, handleBlClear);
  server.on("/allow", HTTP_POST, handleAllow);
  server.on("/records", HTTP_POST, handleRecords);
  server.on("/api/bl/pause", HTTP_POST, handleBlPause);
  server.on("/api/bl/abort", HTTP_POST, handleBlAbort);
  server.on("/sources", HTTP_POST, handleSources);
  server.on("/fwd", HTTP_POST, handleFwd);
  server.on("/vpn", HTTP_POST, handleVpn);
  server.on("/macs", HTTP_POST, handleMacs);
  server.on("/api/mac", HTTP_POST, handleMacApi);
  server.on("/static", HTTP_POST, handleStatic);
  server.on("/api/known", HTTP_GET, handleKnown);
  server.on("/api/cli", HTTP_POST, handleCli);
  server.on("/logo.svg", HTTP_GET, handleLogo);
  server.on("/favicon.ico", HTTP_GET, handleLogo);
  server.on("/api/nick", HTTP_POST, handleNick);
  server.on("/sched", HTTP_POST, handleSched);
  server.on("/api/backup", HTTP_GET, handleBackup);
  server.on("/api/restore", HTTP_POST, handleRestore);
  server.on("/api/wifiqr", HTTP_GET, handleWifiQr);
  server.on("/api/static", HTTP_POST, handleStaticApi);
  server.on("/api/qlog", HTTP_GET, handleQlog);
  server.on("/api/qlog/clear", HTTP_POST, handleQlogClear);
  server.on("/logout", HTTP_POST, handleLogout);
  server.on("/reboot", HTTP_POST, handleReboot);
  server.on("/factory", HTTP_POST, handleFactory);
  server.onNotFound([]() {
    if (setupMode) {                                               // captive-portal probes (generate_204, hotspot-detect, connecttest ...)
      server.sendHeader("Location", String("http://") + apIp().toString() + "/");
      server.sendHeader("Cache-Control", "no-store");
      server.send(302, "text/plain", "");
      return;
    }
    server.send(404, "text/plain", "Not found");
  });
  server.begin();
  logMsg("Config page ready at http://" + apIp().toString() + "/ (AP side only)");
  xTaskCreatePinnedToCore(webTask, "web", 16384, NULL, 2, NULL, WEB_TASK_CORE);   // only after the routes exist
}

static void vpnTick() {                                                // starts the WireGuard tunnel once the upstream and the clock are ready
#if ENABLE_WIREGUARD
  if (!vpnPending || !staUp) return;
  static bool timeWait = false;
  static uint32_t t0 = 0;
  if (!timeWait) { timeWait = true; t0 = millis(); vpnStatus = "waiting for the time (NTP)"; logMsg("VPN: waiting for NTP time"); }
  if (time(nullptr) < 1700000000L) {
    if (millis() - t0 > 30000) {
      vpnPending = false; timeWait = false; vpnStatus = "no time sync: clients stay offline";
      logMsg("VPN: no NTP time, the tunnel is not started; clients stay offline (kill switch)");
    }
    return;
  }
  IPAddress ip;
  ip.fromString(cfg.vpnIp);
  IPAddress subnet(255, 255, 255, 0);
  IPAddress gateway(0, 0, 0, 0);
  IPAddress allowedIp(0, 0, 0, 0);
  IPAddress allowedMask(0, 0, 0, 0);

  vpnStatus = "starting";
  logMsg("VPN: starting WireGuard (this can take several seconds while the server name is resolved)");
  bool ok = wg.begin(
    ip,                       // localIP
    subnet,                   // Subnet
    0,                        // localPort (0 = ephemeral/random port)
    gateway,                  // Gateway
    cfg.vpnKey.c_str(),       // privateKey
    cfg.vpnEndpoint.c_str(),  // remotePeerAddress
    cfg.vpnPeerKey.c_str(),   // remotePeerPublicKey
    cfg.vpnPort,              // remotePeerPort
    allowedIp,                // allowedIP (0.0.0.0/0 = full tunnel)
    allowedMask,              // allowedMask
    true,                     // make_default
    nullptr,                  // presharedKey
    nullptr,                  // output_cb
    nullptr,                  // input_cb
    nullptr,                  // link_cb
    nullptr,                  // link_cb_data
    1420                      // mtu
  );
  vpnPending = false; timeWait = false;
  if (!ok) { vpnStatus = "start failed: clients stay offline"; logMsg("VPN: WireGuard failed to start; clients stay offline (kill switch)"); return; }
  struct netif* wgn = nullptr;
  struct netif* it;
  NETIF_FOREACH(it) { if (it->name[0] == 'w' && it->name[1] == 'g') wgn = it; }
  if (!wgn) { vpnStatus = "no tunnel interface found: clients stay offline"; logMsg("VPN: tunnel interface not found; clients stay offline"); return; }
  wgn->mtu = 1420;                                                     // leave room for the WireGuard overhead
  vpnNif = wgn;
  LOCK_TCPIP_CORE(); netif_set_default(wgn); UNLOCK_TCPIP_CORE();       // all routed traffic, including DNS lookups, goes through the tunnel
  vpnUp = true; vpnStatus = "tunnel up (full tunnel)";
  logMsg("VPN: tunnel up, sharing the connection now");
  enableNatAndDns();
#endif
}


// Serial console (115200 baud, line ending Newline). Physical access to the USB port is the recovery path.
static void serialCli() {
  static String line;
  int ch;
  while ((ch = sRead()) >= 0) {
    char c = (char)ch;
    if (c != '\n' && c != '\r') { if (line.length() < 40) line += c; continue; }
    line.trim(); line.toLowerCase();
    if (!line.length()) continue;
    String cmd = line; line = "";
    if (cmd == "help") sPrintln("Serial commands:\n  status   version, signal and memory\n  wifi     show the Wi-Fi name, Wi-Fi password and admin page address\n  newpass  set a NEW admin password and show it (use this when you lost it)\n  help     this text");
    else if (cmd == "wifi") { if (setupMode) sPrintf("Setup mode: join the open network %s, press BOOT once and open http://192.168.%u.1/\n", cfg.apSsid.c_str(), cfg.apOct);
                             else sPrintf("Wi-Fi SSID     : %s\nWi-Fi password: %s\nAdmin page     : http://192.168.%u.1/\n", cfg.apSsid.c_str(), cfg.apPass.c_str(), cfg.apOct); }
    else if (cmd == "newpass") {
      String pw = randPw(14);
      cfg.salt = randHex(16); cfg.hash = kdf(cfg.salt, pw);
      prefs.putString("salt", cfg.salt); prefs.putString("hash", cfg.hash);
      sid = ""; csrf = "";
      sPrintf("New admin password: %s\n", pw.c_str());
      logMsg("Admin password reset from the Serial console");
    } else if (cmd == "status") {
      sPrintf("Version %s\nUpstream %s, signal %d dBm\nMemory %u KB free, lowest under load %u KB, packets dropped to protect it %u\n", GK_VERSION, staUp ? "up" : "down", (int)WiFi.RSSI(), (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)((ramLow == 0xFFFFFFFF ? ESP.getFreeHeap() : ramLow) / 1024), (unsigned)ramDrops);
    } else sPrintln("Unknown command. Type help");
  }
}

static void maintenance() {
  serialCli();
  setupTick();
  vpnTick();
  vpnKeepRoute();
  if (rebootAt && millis() > rebootAt && (!(blSaving || blSavePending) || millis() - rebootAt > 180000UL)) { saveTotals(); if (cfg.adblock && cacheNew) cacheSave(); if (leaseDirty) leasesSave(); delay(50); ESP.restart(); }
  if (reconnectAt && millis() > reconnectAt) { reconnectAt = 0; if (staSwitch) { staSwitch = false; startSta(); } else esp_wifi_connect(); }
  static uint32_t lastSch = 0;                                                  // schedule blocking: enforce the windows
  if (schN && millis() - lastSch > 30000UL) { lastSch = millis(); kickDisallowed(); }
  static uint32_t lastLeaseSave = 0;                                            // remember device names across reboots
  if (leaseDirty && millis() - lastLeaseSave > 600000UL) { lastLeaseSave = millis(); leasesSave(); }
  static uint32_t lastCacheSave = 0;                                            // persist new DNS records at most once an hour
  if (cfg.adblock && cacheNew >= 10 && millis() - lastCacheSave > 3600000UL) { lastCacheSave = millis(); cacheNew = 0; cacheSave(); }
  if (blSavePending && !blSaving) { blSavePending = false; blSaveStart(); }                       // flash write happens here, not in the web request
  if (blLoading && millis() - blLastChunk > 60000) { logMsg("Blocklist upload stalled, restoring the previous list"); blAbort(); }
  if (millis() - lastTotSave > 1800000UL) { lastTotSave = millis(); saveTotals(); }   // lifetime counters, every 30 min

  if (cfg.wdMin && cfg.staSsid.length() && !otaBusy) {  // self-heal: reboot if the upstream stays down
    if (staUp) offlineSince = 0;
    else if (!offlineSince) offlineSince = millis();
    else if (!rebootAt && millis() - offlineSince > (uint32_t)cfg.wdMin * 60000UL) {
      logMsg("Upstream down too long, rebooting");
      rebootAt = millis() + 500;
    }
  }

  static uint32_t btn = 0;                             // hold BOOT 2-4 s = switch the MAC filter off, 5 s = factory reset
  if (digitalRead(RESET_PIN) == LOW) {
    if (!btn) btn = millis(); else if (millis() - btn > 5000) factoryReset();
  } else {
    if (btn && setupMode && millis() - btn >= 60 && millis() - btn < 2000) setupButtonPress();
    if (btn && millis() - btn > 2000 && millis() - btn <= 5000 && cfg.macMode) {
      cfg.macMode = 0; prefs.putUChar("macMode", 0);
      logMsg("MAC filter switched off with the BOOT button");
    }
    btn = 0;
  }
}

void loop() {
  vTaskDelete(NULL);                                   // everything runs in webTask and the other tasks: give the 8 KB stack of this one back
}
