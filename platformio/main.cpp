// PlatformIO entry point: compiles the Arduino sketch as it is. Edit the .ino file, not this one.
// The libraries are listed here because PlatformIO does not look for them inside .ino files.
#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <Preferences.h>
#include <Update.h>
#include <LittleFS.h>
#include <Adafruit_NeoPixel.h>
#include <WireGuard-ESP32.h>
#include "../esp32s3_secure_router.ino"
