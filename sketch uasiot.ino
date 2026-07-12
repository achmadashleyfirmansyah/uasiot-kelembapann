/*
 * ============================================================
 *  ESP32 + DHT22 + MQTT (HiveMQ) + Enkripsi AES-128
 * ============================================================
 *  - Membaca suhu & kelembapan dari DHT22
 *  - Mengenkripsi payload JSON dengan AES-128-CBC (mbedtls)
 *  - Mengirim (publish) hasil enkripsi (Base64) ke broker MQTT
 *  - Relay 1 & 2 dikontrol OTOMATIS berdasarkan suhu & kelembapan
 *  - Status relay & alarm juga dikirim ke MQTT (terenkripsi)
 *  - Website akan mendekripsi data ini untuk ditampilkan realtime
 *
 *  LIBRARY YANG DIBUTUHKAN (install via Library Manager):
 *  1. PubSubClient   (by Nick O'Leary)
 *  2. DHT sensor library (by Adafruit) + Adafruit Unified Sensor
 *  3. ArduinoJson    (by Benoit Blanchon)
 *
 *  CATATAN: AESLib DIHAPUS — diganti mbedtls (built-in ESP32)
 *           agar kompatibel 100% dengan CryptoJS di browser.
 * ============================================================
 */

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <DHT.h>
#include <ArduinoJson.h>
#include <mbedtls/aes.h>
#include <mbedtls/base64.h>
#include <string.h>

// ================= WIFI =================
const char* ssid     = "Israel babi";
const char* password = "12345678";

// ================= MQTT =================
const char* mqtt_server       = "broker.hivemq.com";
const int   mqtt_port         = 8883;                // TLS
const char* mqtt_topic        = "uasiot/kelembapan"; // topic data sensor
const char* mqtt_topic_status = "uasiot/status";     // topic status relay

WiFiClientSecure espClient;
PubSubClient client(espClient);

// ================= DHT =================
#define DHTPIN 4
#define DHTTYPE DHT22
DHT dht(DHTPIN, DHTTYPE);

// ================= LED =================
#define LED_WIFI  18
#define LED_MQTT  19
#define LED_ALARM 21

// ================= RELAY =================
#define RELAY1 26   // Relay suhu
#define RELAY2 27   // Relay kelembapan

// ================= AES KEY / IV =================
// !!! HARUS SAMA PERSIS dengan AES_KEY_STR & AES_IV_STR di dashboard.html !!!
// Key 16 byte = AES-128-CBC
const uint8_t aes_key[16] = {'U','A','S','I','O','T','2','0','2','5','S','E','C','K','E','Y'};
const uint8_t aes_iv[16]  = {'1','2','3','4','5','6','7','8','9','0','A','B','C','D','E','F'};

// ================= FUNGSI ENKRIPSI AES-128-CBC (mbedtls) =================
// Kompatibel penuh dengan CryptoJS.AES.decrypt di browser
String encryptAES(String plaintext) {
  // PKCS7 Padding — agar panjang data kelipatan 16 byte
  int inputLen = plaintext.length();
  int padLen   = 16 - (inputLen % 16);          // pad minimal 1 byte
  int totalLen = inputLen + padLen;

  uint8_t padded[totalLen];
  memcpy(padded, plaintext.c_str(), inputLen);
  memset(padded + inputLen, padLen, padLen);    // isi padding dengan nilai padLen (PKCS7)

  // Enkripsi AES-128-CBC
  uint8_t iv_copy[16];
  memcpy(iv_copy, aes_iv, 16);                  // IV harus dicopy agar tidak termodifikasi

  uint8_t cipher[totalLen];
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  mbedtls_aes_setkey_enc(&ctx, aes_key, 128);
  mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT, totalLen, iv_copy, padded, cipher);
  mbedtls_aes_free(&ctx);

  // Encode ke Base64
  size_t outLen;
  uint8_t b64buf[400];
  mbedtls_base64_encode(b64buf, sizeof(b64buf), &outLen, cipher, totalLen);

  return String((char*)b64buf).substring(0, outLen);
}

// ================= WIFI CONNECT =================
void setup_wifi() {
  Serial.println("Menghubungkan ke WiFi...");
  WiFi.begin(ssid, password);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
    digitalWrite(LED_WIFI, !digitalRead(LED_WIFI));
  }

  digitalWrite(LED_WIFI, HIGH);
  Serial.println();
  Serial.println("WiFi Terhubung");
  Serial.print("IP Address: ");
  Serial.println(WiFi.localIP());
}

// ================= MQTT CONNECT =================
void reconnect() {
  while (!client.connected()) {
    Serial.print("Menghubungkan MQTT... ");

    String clientId = "ESP32-";
    clientId += String(random(0xffff), HEX);

    if (client.connect(clientId.c_str())) {
      Serial.println("Berhasil");
      digitalWrite(LED_MQTT, HIGH);
    } else {
      Serial.print("Gagal, rc=");
      Serial.println(client.state());
      digitalWrite(LED_MQTT, !digitalRead(LED_MQTT));
      delay(2000);
    }
  }
}

// ================= SETUP =================
void setup() {
  Serial.begin(115200);

  pinMode(LED_WIFI, OUTPUT);
  pinMode(LED_MQTT, OUTPUT);
  pinMode(LED_ALARM, OUTPUT);

  pinMode(RELAY1, OUTPUT);
  pinMode(RELAY2, OUTPUT);

  // Relay OFF saat awal (modul relay aktif-LOW)
  digitalWrite(RELAY1, HIGH);
  digitalWrite(RELAY2, HIGH);

  dht.begin();

  setup_wifi();
  espClient.setInsecure();  // skip verifikasi sertifikat (ok untuk testing broker publik)

  client.setServer(mqtt_server, mqtt_port);
  client.setBufferSize(512);  // perbesar buffer agar Base64 ciphertext muat

  randomSeed(micros());
}

// ================= LOOP =================
void loop() {

  if (!client.connected()) {
    reconnect();
  }
  client.loop();

  float suhu = dht.readTemperature();
  float hum  = dht.readHumidity();

  if (isnan(suhu) || isnan(hum)) {
    Serial.println("Gagal membaca sensor DHT22");
    digitalWrite(LED_ALARM, HIGH);
    delay(2000);
    return;
  }

  // ================= KONTROL RELAY OTOMATIS =================
  bool relay1_on = (suhu > 30);   // Relay 1 aktif jika suhu > 30°C
  bool relay2_on = (hum  < 60);   // Relay 2 aktif jika kelembapan < 60%

  digitalWrite(RELAY1, relay1_on ? LOW : HIGH);
  digitalWrite(RELAY2, relay2_on ? LOW : HIGH);

  // ================= ALARM =================
  bool alarm_on = (suhu > 35 || hum < 40);
  digitalWrite(LED_ALARM, alarm_on ? HIGH : LOW);

  // ================= BUAT PAYLOAD JSON =================
  StaticJsonDocument<200> doc;
  doc["suhu"]       = serialized(String(suhu, 2));
  doc["kelembapan"] = serialized(String(hum, 2));
  doc["relay1"]     = relay1_on;
  doc["relay2"]     = relay2_on;
  doc["alarm"]      = alarm_on;

  String payload;
  serializeJson(doc, payload);

  // ================= ENKRIPSI & PUBLISH =================
  String encryptedPayload = encryptAES(payload);
  client.publish(mqtt_topic, encryptedPayload.c_str());

  // ================= SERIAL MONITOR (debug) =================
  Serial.println("==============================");
  Serial.print("Suhu      : "); Serial.print(suhu); Serial.println(" C");
  Serial.print("Kelembapan: "); Serial.print(hum);  Serial.println(" %");
  Serial.print("Relay1    : "); Serial.println(relay1_on ? "ON" : "OFF");
  Serial.print("Relay2    : "); Serial.println(relay2_on ? "ON" : "OFF");
  Serial.print("JSON asli : "); Serial.println(payload);
  Serial.print("Terenkripsi (Base64): "); Serial.println(encryptedPayload);
  Serial.print("Publish ke Topic: "); Serial.println(mqtt_topic);

  delay(3000);
}
