// receiver step 10: added WiFi + HTTP logging to a backend server.
// Every access decision (GRANTED/DENIED) is now POSTed as JSON to SERVER_URL,
// in addition to the existing Serial output. Logging failures are non-blocking:
// if WiFi/server is unreachable, the door still operates normally, it just
// won't have a remote log entry for that event.
//
// NOTE: WIFI_SSID, WIFI_PASSWORD, SERVER_URL, hmacKey and aesKey now live in
// a local secrets.h file (same folder as this sketch) instead of being
// hardcoded here. Nothing else changed, except one Serial.println of
// KEY_VERSION at boot so you can visually compare it against the
// transmitter's Serial Monitor and confirm both laptops have matching
// secrets.h copies.

#include <ELECHOUSE_CC1101_SRC_DRV.h>
#include <ESP32Servo.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include "mbedtls/md.h"
#include "mbedtls/aes.h"
#include "secrets.h"

// WIFI_SSID, WIFI_PASSWORD, SERVER_URL are provided by secrets.h

const int SERVO_PIN = 13;
const int TOGGLE_SWITCH_PIN = 16;
Servo doorServo;

uint32_t rxCount = 0;
uint32_t lastAcceptedCounter = 0;
unsigned long lastRxTime = 0;
const unsigned long RX_TIMEOUT = 3000;

bool isRollingModeActive = false;
bool switchPressed = false;

const int PACKET_LEN = 28;

#define CMD_OPEN 0x01

const uint8_t MAGIC_0 = 0x5A;
const uint8_t MAGIC_1 = 0xC3;
const uint8_t MAGIC_2 = 0x7E;

// hmacKey and aesKey are provided by secrets.h

void flushAndReArmRx() {
  ELECHOUSE_cc1101.setSidle();
  ELECHOUSE_cc1101.SpiStrobe(CC1101_SFRX);
  ELECHOUSE_cc1101.SetRx();
}

void calculateHMAC(uint8_t* payload, size_t payloadLen, uint8_t* outHmac) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, hmacKey, 16);
  mbedtls_md_hmac_update(&ctx, payload, payloadLen);
  mbedtls_md_hmac_finish(&ctx, outHmac);
  mbedtls_md_free(&ctx);
}

bool hmacMatches(uint8_t* plainCounter, uint8_t* ciphertext, uint8_t* receivedHmacTrunc) {
  uint8_t hmacInput[12];
  memcpy(hmacInput, plainCounter, 4);
  memcpy(hmacInput + 4, ciphertext, 8);

  uint8_t expectedHmac[32];
  calculateHMAC(hmacInput, 12, expectedHmac);

  uint8_t diff = 0;
  for (int i = 0; i < 16; i++) diff |= (expectedHmac[i] ^ receivedHmacTrunc[i]);
  return diff == 0;
}

void buildNonceFromCounter(uint32_t counter, uint8_t* nonce16) {
  memset(nonce16, 0, 16);
  nonce16[0] = (counter >> 24) & 0xFF;
  nonce16[1] = (counter >> 16) & 0xFF;
  nonce16[2] = (counter >> 8)  & 0xFF;
  nonce16[3] = counter & 0xFF;
}

void aesCtrCrypt(uint32_t counter, const uint8_t* input, size_t len, uint8_t* output) {
  uint8_t nonce[16];
  buildNonceFromCounter(counter, nonce);
  uint8_t streamBlock[16] = {0};
  size_t ncOff = 0;

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, aesKey, 128);
  mbedtls_aes_crypt_ctr(&aes, len, &ncOff, nonce, streamBlock, input, output);
  mbedtls_aes_free(&aes);
}

bool staticStructureMatches(uint8_t* dataBlock) {
  return dataBlock[5] == MAGIC_0 && dataBlock[6] == MAGIC_1 && dataBlock[7] == MAGIC_2;
}

void openDoor() {
  Serial.println("[ACTUATOR] Opening door...");
  doorServo.write(90);
  delay(1500);
  doorServo.write(0);
  Serial.println("[ACTUATOR] Door locked again.");
}

void executeCommand(uint8_t cmd) {
  switch (cmd) {
    case CMD_OPEN:
      Serial.println("[CMD] CMD_OPEN received -> actuating.");
      openDoor();
      break;
    default:
      Serial.print("[CMD] Unknown command byte 0x");
      Serial.println(cmd, HEX);
      break;
  }
}

// Non-blocking-ish HTTP POST. Uses a short timeout so a dead server/WiFi
// doesn't stall the RF receive loop for long. Fire-and-forget style logging.
String toHexString(const byte* buf, int len) {
  String out = "";
  for(int i=0; i<len; i++) {
    if(buf[i] < 0x10) out += "0";
    out += String(buf[i], HEX);
  }
  return out;
}

void logToServer(uint32_t counter, const char* mode, const char* verdict, const char* reason, const byte* buffer = NULL) {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[LOG] WiFi not connected - skipping remote log.");
    return;
  }

  HTTPClient http;
  http.setTimeout(1500); // ms - keep short so RF loop isn't blocked long
  http.begin(SERVER_URL);
  http.addHeader("Content-Type", "application/json");

  String payload = "{";
  payload += "\"counter\":" + String(counter) + ",";
  payload += "\"mode\":\"" + String(mode) + "\",";
  payload += "\"verdict\":\"" + String(verdict) + "\",";
  payload += "\"reason\":\"" + String(reason) + "\",";
  if (buffer != NULL) {
    payload += "\"raw_buffer\":\"" + toHexString(buffer, 28) + "\",";
    payload += "\"aes_block\":\"" + toHexString(buffer + 4, 8) + "\",";
    payload += "\"hmac_tag\":\"" + toHexString(buffer + 12, 16) + "\",";
  }
  payload += "\"uptime_ms\":" + String(millis());
  payload += "}";

  int httpCode = http.POST(payload);
  if (httpCode > 0) {
    Serial.print("[LOG] Server responded: "); Serial.println(httpCode);
  } else {
    Serial.print("[LOG] POST failed: "); Serial.println(http.errorToString(httpCode));
  }
  http.end();
}

void connectWiFi() {
  Serial.print("[WiFi] Connecting to "); Serial.println(WIFI_SSID);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long startAttempt = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - startAttempt < 10000) {
    delay: ; // no-op label avoided
    delay(300);
    Serial.print(".");
  }

  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\n[WiFi] Connected. IP: " + WiFi.localIP().toString());
  } else {
    Serial.println("\n[WiFi] Connection failed - will retry in background is NOT implemented.");
    Serial.println("[WiFi] Door will continue operating; remote logging disabled until reconnect.");
  }
}

void setup() {
  Serial.begin(115200);

  pinMode(TOGGLE_SWITCH_PIN, INPUT_PULLUP);
  doorServo.attach(SERVO_PIN, 500, 2400);
  doorServo.write(0);

  ELECHOUSE_cc1101.setSpiPin(18,19,23,5);
  ELECHOUSE_cc1101.setGDO0(4);
  ELECHOUSE_cc1101.Init();
  ELECHOUSE_cc1101.setMHZ(433.92);
  ELECHOUSE_cc1101.setCCMode(1);

  flushAndReArmRx();
  lastRxTime = millis();

  connectWiFi();

  Serial.println("=== RECEIVER (STEP 10: burst-aware + WiFi HTTP logging) ===");
  Serial.println(isRollingModeActive ? "[MODE] ROLLING (secure)" : "[MODE] STATIC (vulnerable)");
  Serial.print("secrets.h KEY_VERSION: "); Serial.println(KEY_VERSION);
}

void loop() {
  bool switchState = digitalRead(TOGGLE_SWITCH_PIN);
  if (switchState == LOW && !switchPressed) {
    switchPressed = true;
    isRollingModeActive = !isRollingModeActive;
    Serial.println(isRollingModeActive
      ? "[SWITCH] -> ROLLING MODE ON"
      : "[SWITCH] -> STATIC MODE ON");
    delay(300);
  }
  if (switchState == HIGH) switchPressed = false;

  if (ELECHOUSE_cc1101.CheckReceiveFlag()) {
    byte buffer[64];
    byte len = ELECHOUSE_cc1101.ReceiveData(buffer);

    if (len > 0) {
      lastRxTime = millis();

      if (ELECHOUSE_cc1101.CheckCRC() && len == PACKET_LEN) {
        rxCount++;

        uint8_t plainCounter[4];
        uint8_t ciphertext[8];
        uint8_t receivedHmacTrunc[16];
        memcpy(plainCounter, buffer, 4);
        memcpy(ciphertext, &buffer[4], 8);
        memcpy(receivedHmacTrunc, &buffer[12], 16);

        uint32_t txCounter =
            ((uint32_t)plainCounter[0] << 24) |
            ((uint32_t)plainCounter[1] << 16) |
            ((uint32_t)plainCounter[2] << 8 ) |
            plainCounter[3];

        const char* modeStr = isRollingModeActive ? "rolling" : "static";

        Serial.println("------------------------");
        Serial.print("RX Packet #"); Serial.println(rxCount);
        Serial.print("Mode         : "); Serial.println(modeStr);
        Serial.print("TX Counter   : "); Serial.println(txCounter);

        if (!isRollingModeActive) {
          uint8_t dataBlock[8];
          aesCtrCrypt(txCounter, ciphertext, 8, dataBlock);
          bool structOk = staticStructureMatches(dataBlock);

          if (structOk) {
            if (txCounter > lastAcceptedCounter) {
              lastAcceptedCounter = txCounter;
            }
            Serial.println("VERDICT      : ACCESS GRANTED (static - replay accepted!)");
            executeCommand(dataBlock[4]);
            logToServer(txCounter, modeStr, "GRANTED", "static_no_hmac_check", buffer);
          } else {
            Serial.println("VERDICT      : ACCESS DENIED (structure mismatch)");
            logToServer(txCounter, modeStr, "DENIED", "structure_mismatch", buffer);
          }
        }
        else {
          bool hmacOk = hmacMatches(plainCounter, ciphertext, receivedHmacTrunc);
          Serial.print("HMAC Status  : "); Serial.println(hmacOk ? "VALID" : "INVALID");
          Serial.print("Last Accepted: "); Serial.println(lastAcceptedCounter);

          if (hmacOk && txCounter > lastAcceptedCounter) {
            uint8_t dataBlock[8];
            aesCtrCrypt(txCounter, ciphertext, 8, dataBlock);
            bool structOk = staticStructureMatches(dataBlock);

            if (structOk) {
              lastAcceptedCounter = txCounter;
              Serial.println("VERDICT      : ACCESS GRANTED (fresh token)");
              executeCommand(dataBlock[4]);
              logToServer(txCounter, modeStr, "GRANTED", "fresh_token", buffer);
            } else {
              Serial.println("VERDICT      : ACCESS DENIED (decrypted structure mismatch)");
              logToServer(txCounter, modeStr, "DENIED", "structure_mismatch", buffer);
            }
          } else {
            const char* reason = !hmacOk ? "invalid_hmac" : "stale_counter_replay";
            Serial.println("VERDICT      : ACCESS DENIED (REPLAY ATTACK - HMAC invalid or counter stale)");
            logToServer(txCounter, modeStr, "DENIED", reason, buffer);
          }
        }

      } else {
        Serial.println("[DROP] CRC failed or unexpected length.");
      }
    }
    flushAndReArmRx();
  }

  if (millis() - lastRxTime > RX_TIMEOUT) {
    flushAndReArmRx();
    lastRxTime = millis();
  }
}