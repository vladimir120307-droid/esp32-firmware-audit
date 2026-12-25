// The greenhouse sensor before the audit. It works, and it makes the mistakes that such devices are known for.
// Every key and password in here is made up or comes from public documentation. None of them opens anything.
#include <Arduino.h>
#include <HTTPClient.h>
#include <HTTPUpdate.h>
#include <Preferences.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>

#include "made_up.h"  // a certificate that has expired and a private key, written by ../build.py

const char *UPDATE = "http://updates.greenhouse.example/firmware.bin";
const char *BROKER = "mqtt://greenhouse:tomatoes-2019@broker.greenhouse.example:1883";
const char *REPORTS = "https://reports.greenhouse.example/v1/readings";
const char *AWS_KEY = "AKIAIOSFODNN7EXAMPLE";  // from Amazon's documentation

Preferences settings;

void connect() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP("Greenhouse-Setup");
  WiFi.begin();  // the network it was given last time
  String password = settings.getString("mqtt_password", "tomatoes-2019");
  Serial.printf("Broker: %s, password: %s\n", BROKER, password.c_str());
}

void report(float degrees) {
  WiFiClientSecure client;
  client.setCACert(EXPIRED_CA);
  client.setPrivateKey(DEVICE_KEY);
  HTTPClient http;
  http.begin(client, REPORTS);
  http.addHeader("X-Access-Key", AWS_KEY);
  http.POST("{\"degrees\":" + String(degrees, 1) + "}");
  http.end();
}

void update() {
  WiFiClient client;
  httpUpdate.update(client, UPDATE);
}

void setup() {
  Serial.begin(115200);
  settings.begin("greenhouse");
  connect();
}

void loop() {
  report(analogReadMilliVolts(36) / 10.0f - 50.0f);
  if (millis() / 86400000UL) update();
  delay(60000);
}
