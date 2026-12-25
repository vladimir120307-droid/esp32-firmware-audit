// Measures soil moisture, sends it to the server and looks for an update once a day.
// Same job as ../before. No password is in here: Wi-Fi and the device token are written
// to the encrypted NVS partition when the device is set up, a different token for each.

#include <stdio.h>
#include <string.h>

#include "esp_adc/adc_oneshot.h"
#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_event.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#define SERVER "https://api.greenhouse.example"
#define MINUTES(n) pdMS_TO_TICKS((n) * 60 * 1000)

static const char *TAG = "sensor";

static void on_wifi(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED) esp_wifi_connect();
}

static void start_wifi(void) {
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));  // takes network and password from NVS
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi, NULL));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
}

static esp_err_t device_token(char *out, size_t size) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open("device", NVS_READONLY, &nvs);
    if (err != ESP_OK) return err;
    err = nvs_get_str(nvs, "token", out, &size);
    nvs_close(nvs);
    return err;
}

static esp_err_t send_moisture(int percent, const char *token) {
    char body[32], bearer[96];
    int size = snprintf(body, sizeof body, "{\"moisture\":%d}", percent);
    snprintf(bearer, sizeof bearer, "Bearer %s", token);
    esp_http_client_config_t config = {
        .url = SERVER "/readings",
        .method = HTTP_METHOD_POST,
        .crt_bundle_attach = esp_crt_bundle_attach,
    };
    esp_http_client_handle_t http = esp_http_client_init(&config);
    esp_http_client_set_header(http, "Authorization", bearer);
    esp_http_client_set_header(http, "Content-Type", "application/json");
    esp_http_client_set_post_field(http, body, size);
    esp_err_t err = esp_http_client_perform(http);
    if (err == ESP_OK && esp_http_client_get_status_code(http) >= 300) err = ESP_FAIL;
    esp_http_client_cleanup(http);
    return err;
}

static void update(void) {
    esp_http_client_config_t http = {
        .url = SERVER "/firmware/sensor.bin",
        .crt_bundle_attach = esp_crt_bundle_attach,
    };
    esp_https_ota_config_t config = {.http_config = &http};
    esp_https_ota_handle_t ota;
    if (esp_https_ota_begin(&config, &ota) != ESP_OK) return;

    esp_app_desc_t found;
    bool newer = esp_https_ota_get_img_desc(ota, &found) == ESP_OK &&
                 strcmp(found.version, esp_app_get_description()->version) != 0;
    esp_err_t err = ESP_ERR_HTTPS_OTA_IN_PROGRESS;
    while (newer && err == ESP_ERR_HTTPS_OTA_IN_PROGRESS) err = esp_https_ota_perform(ota);
    if (err != ESP_OK) {
        esp_https_ota_abort(ota);
    } else if (esp_https_ota_finish(ota) == ESP_OK) {  // checks the signature
        esp_restart();
    }
}

void app_main(void) {
    ESP_ERROR_CHECK(nvs_flash_init());
    start_wifi();

    adc_oneshot_unit_handle_t adc;
    adc_oneshot_unit_init_cfg_t unit = {.unit_id = ADC_UNIT_1};
    adc_oneshot_chan_cfg_t channel = {.atten = ADC_ATTEN_DB_12, .bitwidth = ADC_BITWIDTH_12};
    ESP_ERROR_CHECK(adc_oneshot_new_unit(&unit, &adc));
    ESP_ERROR_CHECK(adc_oneshot_config_channel(adc, ADC_CHANNEL_6, &channel));

    char token[65] = "";
    if (device_token(token, sizeof token) != ESP_OK) ESP_LOGE(TAG, "this device has not been set up");

    for (int round = 0;; round++) {
        int raw = 0;
        adc_oneshot_read(adc, ADC_CHANNEL_6, &raw);
        if (send_moisture(100 - raw * 100 / 4095, token) == ESP_OK) {
            esp_ota_mark_app_valid_cancel_rollback();  // the new firmware reaches the server, keep it
        }
        if (round % 144 == 1) update();
        vTaskDelay(MINUTES(10));
    }
}
