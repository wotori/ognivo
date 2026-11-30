idf_component_register(
    SRCS "board.c" "ports.c" "identity.c" "settings.c" "commands.c"
         "channels.c" "spool.c" "relay_link.c" "web_api.c" "ota.c"
         "manifest.c" "diagnostics.c" "service_ap.c"
    INCLUDE_DIRS "."
    REQUIRES esp_eth esp_netif esp_event esp_driver_spi esp_driver_gpio esp_driver_uart
             nvs_flash app_update esp_timer json tcp_transport esp_app_format
             esp_https_server esp_http_client esp_wifi esp_psram bootloader_support mbedtls
    EMBED_TXTFILES "../../web/index.html" "../../web/app.js" "../../web/style.css"
    WHOLE_ARCHIVE
)
# Точка входа в Rust вызывает адаптеры, когда линкер уже просмотрел libmain.a.
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "${CMAKE_BINARY_DIR}/rust/libognivo_device.a")
endif()
