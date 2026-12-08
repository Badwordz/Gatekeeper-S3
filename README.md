# Gatekeeper S3

A secure Wi-Fi NAT router with DNS ad blocking for the **ESP32-S3**, built in the Arduino IDE.
It joins your existing Wi-Fi as an upstream, shares it through its own access point, and gives you a web dashboard to see and control everything.

> Hobby project. Use at your own risk. It has not been audited, so do not rely on it as your only line of defence.

## Features

- **NAT router**: connects to an upstream Wi-Fi network (with an optional backup network and automatic failover) and serves its own access point.
- **DNS ad blocker**: the blocklist lives in PSRAM and is stored encrypted (AES-256 + HMAC) in flash.
- **WireGuard VPN uplink** with a kill switch: clients stay offline if the tunnel is down.
- **Dashboard**: overview, devices, security, tools and settings, plus a live topology view with per-device traffic.
- **Device control**: nicknames, MAC allow/block lists, static DHCP leases and schedule blocking (for example 22:00-07:00).
- **Alerts and tools**: new-device alert, speed test, Wi-Fi QR code, backup and restore of settings (secrets excluded), OTA firmware update.
- **Status light**: the on-board RGB LED shows the router state and traffic.
- **Crash diagnostics**: the last reset reason and the heap state just before it are shown in the log.

## Hardware

| Part | Notes |
|---|---|
| ESP32-S3 board with PSRAM | For example an ESP32-S3 DevKitC-1 N8R8. 8 MB flash and 8 MB PSRAM recommended. |
| 5 V USB supply, 1 A or more | A weak supply can cause brownout resets under heavy Wi-Fi load. |

Pins used:

| GPIO | Function |
|---|---|
| 48 | On-board RGB status LED (WS2812) |
| 0 | BOOT button: hold for 5 s while running to factory reset |

## Setup

### 1. Arduino IDE

1. Install **Arduino IDE 2.x** and the **esp32 by Espressif Systems** board package, version **3.x**.
2. Install these libraries with the Library Manager:
   - **Adafruit NeoPixel** (drives the on-board RGB LED)
   - **WireGuard-ESP32** (by Tinkerforge), only needed for the VPN. To build without it, set `#define ENABLE_WIREGUARD 0` at the top of the sketch.
3. Put the `.ino` file in a folder with the same name (the Arduino IDE requires this) and open it.

### 2. Board settings (Tools menu)

| Setting | Value |
|---|---|
| Board | ESP32S3 Dev Module |
| PSRAM | OPI PSRAM (N8R8 / N16R8) or QSPI PSRAM, matching your board |
| Flash Size | The real size of your chip, for example 8 MB (the blocklist uses the spare flash) |
| Partition Scheme | Any scheme with OTA, for example Default 4MB with spiffs or 8MB with OTA |
| USB CDC On Boot | Enabled (Serial Monitor then works over the native USB port) |

Upload the sketch and open the Serial Monitor at **115200 baud**.

### 3. First boot

1. On first boot the router prints its Wi-Fi name, Wi-Fi password and admin password on Serial. They repeat every 10 seconds for 10 minutes, or until the first login.
2. Join the access point (default name `Gatekeeper-xxxx`) and open **http://gatekeeper.local** (or the router's address, `192.168.x.1`).
3. Log in, then set your upstream Wi-Fi network under Settings and save. The router reboots and connects.
4. Optional: turn on the ad blocker under *Hardware & features*, then load a blocklist under *Security*. Reconnect your devices afterwards so they pick up the router as DNS server.

### Serial commands

Type these in the Serial Monitor:

| Command | Action |
|---|---|
| `help` | List the commands |
| `wifi` | Show the access point name and password |
| `newpass` | Generate a new admin password |

## Troubleshooting

- **Reboots under heavy load**: check the USB supply and cable first. After a reboot the dashboard log shows `Last reset: ...` with the cause.
- **No Serial output**: with *USB CDC On Boot* enabled, use the board's native USB port.
- **Compile error about a missing library**: install **Adafruit NeoPixel**, and **WireGuard-ESP32** or set `ENABLE_WIREGUARD` to 0.
- **Blocklist will not fit**: check that PSRAM is enabled in the Tools menu.

## License

Released under the MIT License. See the `LICENSE` file.
