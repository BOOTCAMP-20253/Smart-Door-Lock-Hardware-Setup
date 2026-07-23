// transmitter step 10: added burst retransmission for RF reliability
// Each button press now sends the SAME packet BURST_COUNT times in a row
// with a small delay between copies. Counter increments ONCE per press,
// not per copy. This mimics how real garage/car remotes achieve reliability
// through physical redundancy rather than protocol logic.
//
// NOTE: hmacKey and aesKey now live in a local secrets.h file (same folder
// as this sketch) instead of being hardcoded here. Nothing else changed,
// except one Serial.println of KEY_VERSION at boot so you can visually
// compare it against the receiver's Serial Monitor and confirm both
// laptops have matching secrets.h copies.

#include <ELECHOUSE_CC1101_SRC_DRV.h>
#include "mbedtls/md.h"
#include "mbedtls/aes.h"
#include "secrets.h"

const int BTN_NORMAL = 26;
const int BTN_REPLAY = 27;

#define CMD_OPEN 0x01

const uint8_t MAGIC_0 = 0x5A;
const uint8_t MAGIC_1 = 0xC3;
const uint8_t MAGIC_2 = 0x7E;

// ---- Burst retransmission config ----
const int BURST_COUNT = 5;       // number of copies sent per button press
const int BURST_DELAY_MS = 40;   // gap between copies (keep short vs debounce window)

uint32_t packetCount = 0;
bool normalPressed = false;
bool replayPressed = false;
bool haveCapturedPacket = false;

const int PACKET_LEN = 28;
uint8_t lastPacket[PACKET_LEN];
uint32_t lastCapturedCounter = 0;

// hmacKey and aesKey are provided by secrets.h

void calculateHMAC(uint8_t* payload, size_t payloadLen, uint8_t* outHmac) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, hmacKey, 16);
  mbedtls_md_hmac_update(&ctx, payload, payloadLen);
  mbedtls_md_hmac_finish(&ctx, outHmac);
  mbedtls_md_free(&ctx);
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

void printHex(uint8_t* buf, int len) {
  for (int i = 0; i < len; i++) {
    if (buf[i] < 16) Serial.print("0");
    Serial.print(buf[i], HEX);
    Serial.print(" ");
  }
  Serial.println();
}

void buildPacket(uint32_t counter, uint8_t command, uint8_t* outPacket) {
  uint8_t dataBlock[8];
  dataBlock[0] = (counter >> 24) & 0xFF;
  dataBlock[1] = (counter >> 16) & 0xFF;
  dataBlock[2] = (counter >> 8)  & 0xFF;
  dataBlock[3] = counter & 0xFF;
  dataBlock[4] = command;
  dataBlock[5] = MAGIC_0;
  dataBlock[6] = MAGIC_1;
  dataBlock[7] = MAGIC_2;

  uint8_t ciphertext[8];
  aesCtrCrypt(counter, dataBlock, 8, ciphertext);

  uint8_t hmacInput[12];
  memcpy(hmacInput, dataBlock, 4);
  memcpy(hmacInput + 4, ciphertext, 8);

  uint8_t fullHmac[32];
  calculateHMAC(hmacInput, 12, fullHmac);

  memcpy(outPacket, dataBlock, 4);
  memcpy(outPacket + 4, ciphertext, 8);
  memcpy(outPacket + 12, fullHmac, 16);
}

// Sends the same packet BURST_COUNT times back-to-back.
// This does NOT change the counter or cryptography - it's purely a
// link-layer reliability measure against random RF packet loss.
void sendBurst(uint8_t* packet) {
  for (int i = 0; i < BURST_COUNT; i++) {
    ELECHOUSE_cc1101.SetTx();
    ELECHOUSE_cc1101.SendData(packet, PACKET_LEN);
    Serial.print("[BURST] copy "); Serial.print(i + 1);
    Serial.print("/"); Serial.println(BURST_COUNT);
    if (i < BURST_COUNT - 1) delay(BURST_DELAY_MS);
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(BTN_NORMAL, INPUT_PULLUP);
  pinMode(BTN_REPLAY, INPUT_PULLUP);

  ELECHOUSE_cc1101.setSpiPin(18,19,23,5);
  ELECHOUSE_cc1101.setGDO0(4);
  ELECHOUSE_cc1101.Init();
  ELECHOUSE_cc1101.setMHZ(433.92);
  ELECHOUSE_cc1101.setCCMode(1);

  Serial.println("=== TRANSMITTER (STEP 10: AES-CTR + HMAC + burst retransmission) ===");
  Serial.print("Burst count per press: "); Serial.println(BURST_COUNT);
  Serial.print("secrets.h KEY_VERSION: "); Serial.println(KEY_VERSION);
}

void loop() {
  bool normalState = digitalRead(BTN_NORMAL);
  bool replayState = digitalRead(BTN_REPLAY);

  if (normalState == LOW && !normalPressed) {
    normalPressed = true;
    packetCount++;

    uint8_t packet[PACKET_LEN];
    buildPacket(packetCount, CMD_OPEN, packet);

    memcpy(lastPacket, packet, PACKET_LEN);
    haveCapturedPacket = true;
    lastCapturedCounter = packetCount;

    Serial.println("\n[BUTTON 1] Legitimate user - new packet, sending burst.");
    Serial.print("Counter: "); Serial.println(packetCount);
    printHex(packet, PACKET_LEN);

    sendBurst(packet);

    Serial.println("[INFO] Wait for door to log ACCESS GRANTED for this counter");
    Serial.println("[INFO] before pressing replay, for a clean replay-attack demo.");

    delay(300);
  }

  if (replayState == LOW && !replayPressed) {
    replayPressed = true;

    if (haveCapturedPacket) {
      Serial.println("\n[BUTTON 2] Attacker - replaying old packet, sending burst.");
      Serial.print("[INFO] Replaying counter: "); Serial.println(lastCapturedCounter);
      printHex(lastPacket, PACKET_LEN);

      sendBurst(lastPacket);
    } else {
      Serial.println("\n[BUTTON 2] No packet captured yet to replay.");
    }

    delay(300);
  }

  if (normalState == HIGH) normalPressed = false;
  if (replayState == HIGH) replayPressed = false;
}