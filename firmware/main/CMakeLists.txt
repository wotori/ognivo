idf_component_register(SRCS "board.c" "ports.c" "identity.c" "settings.c" "relay_link.c" INCLUDE_DIRS "." REQUIRES esp_eth esp_netif esp_event esp_driver_spi esp_driver_gpio esp_driver_uart nvs_flash app_update esp_timer json tcp_transport esp_app_format)
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "${CMAKE_BINARY_DIR}/rust/libognivo_device.a")
endif()
