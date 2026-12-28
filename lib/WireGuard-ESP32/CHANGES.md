# Changes in this copy

This is the [Tinkerforge fork](https://github.com/Tinkerforge/WireGuard-ESP32-Arduino) of
[WireGuard-ESP32-Arduino](https://github.com/ciniml/WireGuard-ESP32-Arduino) (commit `32e664a`), with one functional change for
Gatekeeper S3: the device pointer is kept in `netif->state` instead of the lwIP client data, because the Arduino core is built
without client data slots. Changed files: `src/wireguardif.c` and `src/WireGuard.cpp`.

The library keeps its own licence, see `LICENSE`.
