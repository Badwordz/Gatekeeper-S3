<p align="center">
  <img src="docs/assets/banner.png" alt="Gatekeeper S3: a secure Wi-Fi NAT router with DNS ad blocking for the ESP32-S3" width="100%">
</p>

<p align="center">
  <a href="https://badwordz.github.io/Gatekeeper-S3/"><img alt="Flash from your browser" src="https://img.shields.io/badge/%E2%9A%A1%20Flash%20from%20your%20browser-38bdf8?style=for-the-badge&labelColor=0b0f17"></a>
</p>

<p align="center">
  <img alt="ESP32-S3" src="https://img.shields.io/badge/ESP32--S3-OPI%20PSRAM-a78bfa?style=flat-square&labelColor=0b0f17">
  <img alt="Arduino" src="https://img.shields.io/badge/PlatformIO%20%7C%20Arduino-esp32%20core%203.x-38bdf8?style=flat-square&labelColor=0b0f17">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-34d399?style=flat-square&labelColor=0b0f17">
</p>

# Gatekeeper S3

A secure Wi-Fi NAT router with DNS ad blocking for the **ESP32-S3**, written as a single Arduino sketch.
It joins your existing Wi-Fi as an upstream, shares it through its own access point, and gives you a web dashboard to see and control everything.

> Hobby project. Use at your own risk. It has not been audited, so do not rely on it as your only line of defence.

## Quick start: flash from your browser

Nothing to install. Open the **[web flasher](https://badwordz.github.io/Gatekeeper-S3/)** in desktop Chrome, Edge or Opera, plug in your ESP32-S3, pick your board and press *Install*. Then join the Wi-Fi network `Gatekeeper-Setup-xxxx`, press the **BOOT** button once and follow the page that opens.

The web flasher installs a prebuilt version of the sketch in this repository. It supports modules with **OPI PSRAM** (N8R8 and N16R8). If you want to change something, [build it yourself](#build-it-yourself).

## First start

<p align="center">
  <img src="docs/assets/setup.png" alt="The setup page: press the BOOT button, then choose a Wi-Fi name and password" width="100%">
</p>

1. The router opens an unprotected network called `Gatekeeper-Setup-xxxx`; the LED blinks purple. Join it with a phone or laptop. The setup page opens by itself, otherwise go to **http://192.168.4.1**.
2. Press the **BOOT** button on the board once. The form unlocks and the LED turns green. This makes sure that only someone next to the board can claim it.
3. Choose a Wi-Fi name and a password of at least 12 characters. The same password opens the dashboard; you can change it later.
4. Join your new network, open **http://gatekeeper.local** and log in. Pick your home Wi-Fi under *Settings* and save. The router restarts and is online.
5. Optional: switch on the ad blocker under *Settings*, then choose blocklists under *Security* and press **Update all lists now**.

The setup network is open, so do this at home and without delay. It closes after 10 minutes; press BOOT to open it again.

## Dashboard

<p align="center">
  <img src="docs/assets/dashboard-overview.png" alt="Dashboard overview with live traffic, upstream status, security posture and system load" width="100%">
</p>
<p align="center">
  <img src="docs/assets/dashboard-devices.png" alt="Network topology, ad blocker statistics and the list of connected clients" width="100%">
</p>
<p align="center"><sub>Illustrations of the dashboard, drawn with the real stylesheet and sample data.</sub></p>

## How it fits in

<p align="center">
  <img src="docs/assets/architecture.png" alt="Gatekeeper S3 sits between the upstream Wi-Fi and your own access point and provides NAT, DNS ad blocking, WireGuard and device control" width="100%">
</p>

## Features

- **NAT router**: connects to an upstream Wi-Fi network (with an optional backup network and automatic failover) and serves its own access point.
- **DNS ad blocker** with room for about 1.1 million domains (N16R8). Pick from 20 ready-made lists or add your own. The list lives in PSRAM and is stored encrypted (AES-256 + HMAC) in flash, so it survives a restart.
- **Setup without a serial monitor**: a setup page on your phone, protected by a button press on the board.
- **WireGuard VPN uplink** with a kill switch: clients stay offline if the tunnel is down.
- **Dashboard**: overview, devices, security, tools and settings, plus a live topology view with per-device traffic.
- **Device control**: nicknames, MAC allow/block lists, static DHCP leases and schedule blocking (for example 22:00-07:00).
- **Alerts and tools**: new-device alert, speed test, Wi-Fi QR code, backup and restore of settings (secrets excluded), OTA firmware update.
- **Status light**: the on-board RGB LED shows the router state and traffic.
- **Crash diagnostics**: the last reset reason and the heap state just before it are shown in the log.

### Blocklists

<p align="center">
  <img src="docs/assets/blocklists.png" alt="Blocklist picker with lists for ads, security, devices and filters" width="100%">
</p>

Tap a list to add it, save, and press **Update all lists now**. Up to 8 lists are merged and duplicates are removed. The lists come from [OISD](https://oisd.nl), [HaGeZi](https://github.com/hagezi/dns-blocklists), [AdGuard](https://github.com/AdguardTeam/AdGuardSDNSFilter) and [StevenBlack](https://github.com/StevenBlack/hosts); your browser downloads them straight from GitHub. Any other list with one domain per line, hosts format or `||domain^` rules works too.

DNS blocking cannot remove ads that come from the same address as the content, such as those in YouTube.

### Speed

About **14 Mbit/s down and 11 Mbit/s up** with the ad blocker on, the average of six runs through an N16R8 board with an external antenna, at -68 dBm to the upstream router. Single runs varied from about 7 to 17 Mbit/s down. A single radio receives and sends every packet, so this is well below the speed of a normal router.

Reception matters most. Aim for an upstream signal of **-65 dBm or better** (see *Upstream signal* on the dashboard), keep the board away from metal and USB 3 cables, and use a module with an external antenna (WROOM-1**U**) if you can. Leave the Wi-Fi mode on **20 MHz**: with 40 MHz our test board kept losing its connection.

### Status light

<p align="center">
  <img src="docs/assets/status-light.png" alt="LED colours: purple booting, blue access point only, amber connecting, green online, cyan download, orange upload, purple updating, red reset" width="100%">
</p>

## Hardware

| Part | Notes |
|---|---|
| ESP32-S3 board with OPI PSRAM | N16R8 (16 MB flash, 8 MB PSRAM) recommended, N8R8 also has a prebuilt image. |
| 2.4 GHz antenna | Only for modules with an antenna connector (WROOM-1U). Connect it before you power the board. |
| 5 V USB supply, 1 A or more | A weak supply can cause brownout resets under heavy Wi-Fi load. |

Pins used:

| GPIO | Function |
|---|---|
| 48 | On-board RGB status LED (WS2812) |
| 0 | BOOT button: press once to unlock the first setup, hold for 5 s while running to factory reset |

## Build it yourself

### PlatformIO (recommended)

This is how the web flasher images are made. It uses tuned Wi-Fi and network settings that the Arduino IDE cannot change.

```
git clone https://github.com/Badwordz/Gatekeeper-S3
cd Gatekeeper-S3
pio run -e n16r8-uart -t upload
```

| Environment | Module | Serial output on |
|---|---|---|
| `n16r8-uart` | 16 MB flash, 8 MB PSRAM | UART port (CH340, CH343, CP210x) |
| `n16r8-usb` | 16 MB flash, 8 MB PSRAM | native USB port |
| `n8r8-uart` | 8 MB flash, 8 MB PSRAM | UART port |
| `n8r8-usb` | 8 MB flash, 8 MB PSRAM | native USB port |

The first build recompiles the ESP-IDF libraries and takes 15 minutes or more. Libraries are downloaded automatically.

### Arduino IDE

Handy for quick changes, but with the standard Wi-Fi settings.

1. Install **Arduino IDE 2.x**, the **esp32 by Espressif Systems** board package (version **3.3** or newer) and the library **Adafruit NeoPixel**. Copy the folder [`lib/WireGuard-ESP32`](lib/WireGuard-ESP32) from this repository to your Arduino `libraries` folder, because the version in the Library Manager may not compile with this core. To build without the VPN, set `#define ENABLE_WIREGUARD 0` at the top of the sketch instead.
2. Put `esp32s3_secure_router.ino` in a folder of the same name and open it.
3. Choose these settings in the Tools menu and upload:

| Setting | Value |
|---|---|
| Board | ESP32S3 Dev Module |
| PSRAM | OPI PSRAM. Without it the dashboard does not fit in memory. |
| Flash Size | The real size of your chip |
| Partition Scheme | 16 MB: *8M with spiffs (3MB APP/1.5MB SPIFFS)*. 8 MB: *Minimal SPIFFS (1.9MB APP with OTA)*. The rest of the flash is used for the blocklist. |
| USB CDC On Boot | Enabled for the native USB port, Disabled for the UART port |

## Updating

Open *Settings → Firmware update (OTA)* on the dashboard and upload the `-ota.bin` file for your board from [`docs/firmware`](docs/firmware). Your settings are kept. Coming from a version before 1.1? Then load the blocklists once more, because the storage format changed.

### Serial commands

Only needed to recover access. Type these in a serial monitor at 115200 baud:

| Command | Action |
|---|---|
| `help` | List the commands |
| `status` | Show the version, signal and free memory |
| `wifi` | Show the access point name and password |
| `newpass` | Generate a new admin password |

## Troubleshooting

- **Slow or unstable**: check the upstream signal and the antenna first, and set the Wi-Fi mode to 20 MHz. See [Speed](#speed).
- **The setup page does not open**: go to http://192.168.4.1 by hand and switch off mobile data on your phone. If the setup network is gone, press BOOT once.
- **Lost the password**: use `newpass` on the serial port, or hold BOOT for 5 seconds to erase everything and start over.
- **Reboots under heavy load**: check the USB supply and cable first. After a reboot the dashboard log shows `Last reset: ...` with the cause.
- **No Serial output**: with *USB CDC On Boot* enabled, use the board's native USB port. With it disabled, use the UART port. In the web flasher, pick the variant that matches the port you plugged in.
- **The web flasher cannot find the board**: use desktop Chrome, Edge or Opera, a data-capable USB cable, and install the driver for your USB chip (CH340/CH343 or CP210x) if your system does not list a serial port. Hold **BOOT** while pressing reset to enter download mode.

## Web flasher builds

The images in [`docs/firmware`](docs/firmware) are built from the sketch in this repository with the `platformio.ini` next to it (arduino-esp32 3.3.8, ESP-IDF 5.5.4). `SHA256SUMS` lists their checksums. Files ending in `-ota.bin` are for updating from the dashboard; the others contain everything for a new board.

## License

Released under the MIT License. See the `LICENSE` file. The web flasher bundles [ESP Web Tools](https://github.com/esphome/esp-web-tools) (Apache-2.0) in `docs/vendor`. `lib/WireGuard-ESP32` is a slightly changed copy of the [Tinkerforge fork](https://github.com/Tinkerforge/WireGuard-ESP32-Arduino) of WireGuard-ESP32-Arduino by Kenta Ida and Daniel Hope, under its own BSD licence.

The 3D board render in the banner uses the ESP32-S3-WROOM-1 module model from the [Espressif KiCad libraries](https://github.com/espressif/kicad-libraries) (CC-BY-SA 4.0, with the KiCad library exception); the rest of the render is an original illustration.
