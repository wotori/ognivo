#include "board.h"
#include "ports.h"
#include "gateway_config.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "driver/uart.h"
#include "esp_eth.h"
#include "esp_eth_mac_spi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_ota_ops.h"
#include "nvs_flash.h"

static void got_address(void *ctx, esp_event_base_t base, int32_t id, void *data)
{
    const ip_event_got_ip_t *event = data;
    ESP_LOGI("ethernet", "DHCP " IPSTR, IP2STR(&event->ip_info.ip));
}

static void start_ethernet(void)
{
    spi_bus_config_t bus = {.mosi_io_num = ETH_MOSI, .miso_io_num = ETH_MISO,
        .sclk_io_num = ETH_CLK, .quadwp_io_num = -1, .quadhd_io_num = -1};
    ESP_ERROR_CHECK(spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_CH_AUTO));
    ESP_ERROR_CHECK(gpio_install_isr_service(0));
    spi_device_interface_config_t device = {.mode = 0, .clock_speed_hz = 20000000,
        .spics_io_num = ETH_CS, .queue_size = 20};
    eth_w5500_config_t chip = ETH_W5500_DEFAULT_CONFIG(SPI2_HOST, &device);
    chip.int_gpio_num = ETH_IRQ;
    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.reset_gpio_num = ETH_RST;
    phy_config.phy_addr = 1;
    esp_eth_mac_t *mac = esp_eth_mac_new_w5500(&chip, &mac_config);
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phy_config);
    ESP_ERROR_CHECK(mac && phy ? ESP_OK : ESP_ERR_NO_MEM);
    esp_eth_config_t config = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t eth;
    ESP_ERROR_CHECK(esp_eth_driver_install(&config, &eth));
    uint8_t address[6];
    ESP_ERROR_CHECK(esp_read_mac(address, ESP_MAC_ETH));
    ESP_ERROR_CHECK(esp_eth_ioctl(eth, ETH_CMD_S_MAC_ADDR, address));
    esp_netif_config_t net_config = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *net = esp_netif_new(&net_config);
    ESP_ERROR_CHECK(net ? ESP_OK : ESP_ERR_NO_MEM);
    ESP_ERROR_CHECK(esp_netif_attach(net, esp_eth_new_netif_glue(eth)));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, got_address, NULL));
    ESP_ERROR_CHECK(esp_eth_start(eth));
}

static void start_uart(uart_port_t port, int tx, int rx, int direction)
{
    const gateway_port_config_t *settings = &gateway_config_active()->ports[port == UART_NUM_1 ? 0 : 1];
    const uart_config_t config = {.baud_rate = settings->baud, .data_bits = UART_DATA_8_BITS,
        .parity = settings->parity == 'E' ? UART_PARITY_EVEN :
                  settings->parity == 'O' ? UART_PARITY_ODD : UART_PARITY_DISABLE,
        .stop_bits = settings->stop_bits == 2 ? UART_STOP_BITS_2 : UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE, .source_clk = UART_SCLK_DEFAULT};
    ESP_ERROR_CHECK(uart_param_config(port, &config));
    ESP_ERROR_CHECK(uart_set_pin(port, tx, rx, direction, UART_PIN_NO_CHANGE));
    ESP_ERROR_CHECK(uart_driver_install(port, 4096, 0, 0, NULL, 0));
    if (direction >= 0) {
        ESP_ERROR_CHECK(uart_set_mode(port, UART_MODE_RS485_HALF_DUPLEX));
    }
}

void board_start(void)
{
    esp_err_t nvs = nvs_flash_init();
    if (nvs != ESP_OK)
        ESP_LOGE("setup", "NVS initialization failed: %s", esp_err_to_name(nvs));
    gateway_config_load();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    start_uart(UART_NUM_1, RS232_TX, RS232_RX, UART_PIN_NO_CHANGE);
    start_uart(UART_NUM_2, RS485_TX, RS485_RX, RS485_DIR);
    gateway_config_console_start();
    start_ethernet();
    ports_start();

    const esp_partition_t *app = esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    if (app && esp_ota_get_state_partition(app, &state) == ESP_OK
            && state == ESP_OTA_IMG_PENDING_VERIFY) {
        ESP_ERROR_CHECK(esp_ota_mark_app_valid_cancel_rollback());
    }
}

void app_main(void)
{
    ognivo_start();
}
