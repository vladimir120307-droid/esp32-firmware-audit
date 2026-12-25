idf_component_register(SRCS "main.c"
                       REQUIRES esp_adc esp_wifi esp_http_client esp_https_ota app_update nvs_flash mbedtls)
