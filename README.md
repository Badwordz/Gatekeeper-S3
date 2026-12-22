<p align="center">
  <img src="docs/assets/banner.png" alt="Gatekeeper S3: a secure Wi-Fi NAT router with DNS ad blocking for the ESP32-S3" width="100%">
</p>

<p align="center">
  <a href="https://badwordz.github.io/Gatekeeper-S3/"><img alt="Flash from your browser" src="https://img.shields.io/badge/%E2%9A%A1%20Flash%20from%20your%20browser-38bdf8?style=for-the-badge&labelColor=0b0f17"></a>
</p>

<p align="center">
  <img alt="ESP32-S3" src="https://img.shields.io/badge/ESP32--S3-OPI%20PSRAM-a78bfa?style=flat-square&labelColor=0b0f17">
  <img alt="Arduino" src="https://img.shields.io/badge/Arduino-esp32%20core%203.x-38bdf8?style=flat-square&labelColor=0b0f17">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-34d399?style=flat-square&labelColor=0b0f17">
</p>

# Gatekeeper S3

A secure Wi-Fi NAT router with DNS ad blocking for the **ESP32-S3**, built in the Arduino IDE.
It joins your existing Wi-Fi as an upstream, shares it through its own access point, and gives you a web dashboard to see and control everything.

> Hobby project. Use at your own risk. It has not been audited, so do not rely on it as your only line of defence.

## Quick start: flash from your browser

No Arduino IDE needed. Open the **[web flasher](https://badwordz.github.io/Gatekeeper-S3/)** in desktop Chrome, Edge or Opera, plug in your ESP32-S3, pick your board and press *Install*. Then continue at [First boot](#3-first-boot).

The web flasher installs a prebuilt version of the sketch in this repository. It supports modules with **OPI PSRAM** (N8R8 and N16R8). For other boards, or if you want to change something, build it yourself as described under [Setup](#setup).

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
- **DNS ad blocker**: the blocklist lives in PSRAM and is stored encrypted (AES-256 + HMAC) in flash.
- **WireGuard VPN uplink** with a kill switch: clients stay offline if the tunnel is down.
- **Dashboard**: overview, devices, security, tools and settings, plus a live topology view with per-device traffic.
- **Device control**: nicknames, MAC allow/block lists, static DHCP leases and schedule blocking (for example 22:00-07:00).
- **Alerts and tools**: new-device alert, speed test, Wi-Fi QR code, backup and restore of settings (secrets excluded), OTA firmware update.
- **Status light**: the on-board RGB LED shows the router state and traffic.
- **Crash diagnostics**: the last reset reason and the heap state just before it are shown in the log.

### Status light

<p align="center">
  <img src="docs/assets/status-light.png" alt="LED colours: purple booting, blue access point only, amber connecting, green online, cyan download, orange upload, purple updating, red reset" width="100%">
</p>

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

You can skip steps 1 and 2 if you use the [web flasher](https://badwordz.github.io/Gatekeeper-S3/).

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
- **No Serial output**: with *USB CDC On Boot* enabled, use the board's native USB port. With it disabled, use the UART port. In the web flasher, pick the variant that matches the port you plugged in.
- **Compile error about a missing library**: install **Adafruit NeoPixel**, and **WireGuard-ESP32** or set `ENABLE_WIREGUARD` to 0.
- **Blocklist will not fit**: check that PSRAM is enabled in the Tools menu.
- **The web flasher cannot find the board**: use desktop Chrome, Edge or Opera, a data-capable USB cable, and install the driver for your USB chip (CH340/CH343 or CP210x) if your system does not list a serial port. Hold **BOOT** while pressing reset to enter download mode.

## Web flasher builds

The prebuilt images in [`docs/firmware`](docs/firmware) are compiled from the unmodified sketch in this repository with arduino-esp32 core 3.3.12, OPI PSRAM and QIO flash. `docs/firmware/SHA256SUMS` lists their checksums. Rebuild them with the same settings (or the Arduino IDE) if you prefer to trust your own binaries.

## License

Released under the MIT License. See the `LICENSE` file. The web flasher bundles [ESP Web Tools](https://github.com/esphome/esp-web-tools) (Apache-2.0) in `docs/vendor`.

The 3D board render in the banner uses the ESP32-S3-WROOM-1 module model from the [Espressif KiCad libraries](https://github.com/espressif/kicad-libraries) (CC-BY-SA 4.0, with the KiCad library exception); the rest of the render is an original illustration.
