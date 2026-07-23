// secrets.h
// Local, per-sketch credentials/keys file. This is NOT shared automatically —
// you must manually copy this exact file into BOTH the transmitter/ folder
// and the Receiver/ folder, on BOTH laptops.
//
// DO NOT commit this file to git. Add "secrets.h" to your .gitignore.
//
// KEY_VERSION: bump this string any time you change the keys below, and
// update it identically in every copy of this file. Both sketches print it
// at boot, so you can eyeball-compare the two Serial Monitors and catch a
// stale/mismatched copy before it costs you a confusing demo.

#ifndef SECRETS_H
#define SECRETS_H

#define KEY_VERSION "v1-2026-07-23"

// ---- WiFi / backend server (used by receiver only) ----
const char* WIFI_SSID     = "YOUR_WIFI_SSID";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";
const char* SERVER_URL    = "http://YOUR_SERVER_IP:3000/api/logs";

// ---- Shared crypto keys (MUST be identical on transmitter and receiver) ----
const uint8_t hmacKey[16] = {
  0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22,
  0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00
};

const uint8_t aesKey[16] = {
  0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
  0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
};

#endif // SECRETS_H