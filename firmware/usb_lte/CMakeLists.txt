idf_component_register(
    SRCS usb_lte.c
    PRIV_REQUIRES sdk_bridge nvs_flash espressif__iot_usbh_cdc espressif__iot_usbh_modem espressif__modem_at
)
