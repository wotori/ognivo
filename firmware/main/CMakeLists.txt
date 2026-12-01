set(ognivo_main "${CMAKE_CURRENT_LIST_DIR}")
set(ognivo_adapters board.c ports.c identity.c enrollment.c settings.c
    spool.c spool_sd.c relay_link.c command_store.c reports.c web_api.c ota.c signature.c service_ap.c network_dns.c)
list(TRANSFORM ognivo_adapters PREPEND "${ognivo_main}/")
if(DEFINED ENV{OGNIVO_WEB_ASSETS})
    set(ognivo_web "$ENV{OGNIVO_WEB_ASSETS}")
else()
    set(ognivo_web "${ognivo_main}/../../web")
endif()

idf_component_register(
    SRCS ${ognivo_adapters}
    INCLUDE_DIRS "${ognivo_main}"
    REQUIRES esp_eth esp_netif esp_event esp_driver_spi esp_driver_gpio esp_driver_uart
             nvs_flash app_update esp_timer tcp_transport esp_app_format
             esp_https_server esp_http_client esp_wifi esp_psram bootloader_support mbedtls
             fatfs sdmmc esp_driver_sdspi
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
