# The Rust archive calls back into this component's RTU and board functions.
idf_component_register(
    SRCS "board.c" "ports.c" "gateway_session.c" "rtu_io.c" "gateway_config.c" "config_json.c"
    INCLUDE_DIRS "."
    WHOLE_ARCHIVE
    REQUIRES esp_eth esp_netif esp_event esp_driver_spi esp_driver_gpio esp_driver_uart
             nvs_flash app_update esp_timer esp_driver_usb_serial_jtag json esp_app_format
)
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "${CMAKE_BINARY_DIR}/rust/libognivo_device.a")
endif()
