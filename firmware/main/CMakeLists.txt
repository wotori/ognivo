set(ognivo_main "${CMAKE_CURRENT_LIST_DIR}")
set(ognivo_adapters board.c ports.c identity.c settings.c channels.c
    spool.c relay_link.c command_store.c web_api.c ota.c signature.c service_ap.c)
list(TRANSFORM ognivo_adapters PREPEND "${ognivo_main}/")
set(ognivo_web "${ognivo_main}/../../web")

idf_component_register(
    SRCS ${ognivo_adapters}
    INCLUDE_DIRS "${ognivo_main}"
    REQUIRES esp_eth esp_netif esp_event esp_driver_spi esp_driver_gpio esp_driver_uart
             nvs_flash app_update esp_timer json tcp_transport esp_app_format
             esp_https_server esp_http_client esp_wifi esp_psram bootloader_support mbedtls
    EMBED_TXTFILES "${ognivo_web}/index.html" "${ognivo_web}/app.js" "${ognivo_web}/style.css"
    WHOLE_ARCHIVE
)
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    if(OGNIVO_CARGO_APP)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE OGNIVO_CARGO_APP)
    else()
        # The Rust entry point calls SDK adapters from this component.
        target_link_libraries(${COMPONENT_LIB} INTERFACE "${CMAKE_BINARY_DIR}/rust/libognivo_device.a")
    endif()
endif()
