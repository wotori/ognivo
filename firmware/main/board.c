#include "bootloader_random.h"
#include "diagnostics.h"
#include "board.h"
#include "ports.h"
#include "identity.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "driver/uart.h"
#include "esp_eth.h"
#include "esp_eth_mac_spi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "lwip/sockets.h"
#include <stdatomic.h>

esp_netif_t *ethernet;
// The default event loop owns updates. Bit zero is carrier state and the
// other bits distinguish successive links even when DHCP assigns the same IP.
static atomic_uint_least32_t ethernet_link;
static portMUX_TYPE diagnostic_mutex=portMUX_INITIALIZER_UNLOCKED;
void diagnostics_lock(void) { portENTER_CRITICAL(&diagnostic_mutex); }
void diagnostics_unlock(void) { portEXIT_CRITICAL(&diagnostic_mutex); }


static void ethernet_link_changed(void *ctx, esp_event_base_t base, int32_t id, void *data)
{
    if ((id != ETHERNET_EVENT_CONNECTED && id != ETHERNET_EVENT_DISCONNECTED) ||
        *(const esp_eth_handle_t *)data != esp_netif_get_io_driver(ctx)) return;

    uint32_t generation = atomic_load_explicit(&ethernet_link, memory_order_relaxed);
    atomic_store_explicit(&ethernet_link, ((generation + 2u) & ~1u) |
        (id == ETHERNET_EVENT_CONNECTED), memory_order_release);
}

static void got_address(void *ctx, esp_event_base_t base, int32_t id, void *data)
{
    const ip_event_got_ip_t *event = data;
    if (event->esp_netif != ctx) return;
    if (event->ip_changed) {
        atomic_fetch_add_explicit(&ethernet_link, 2u, memory_order_release);
    }
    diag_event(DIAG_ETHERNET_IP,true);
    ESP_LOGI("ethernet", "DHCP " IPSTR, IP2STR(&event->ip_info.ip));
}

bool board_ethernet_path(board_ipv4_path_t *path)
{
    uint32_t before = atomic_load_explicit(&ethernet_link, memory_order_acquire);
    esp_netif_ip_info_t ip;
    if (!(before & 1u) || !ethernet || !esp_netif_is_netif_up(ethernet) ||
        esp_netif_get_ip_info(ethernet, &ip) != ESP_OK || !ip.ip.addr ||
        before != atomic_load_explicit(&ethernet_link, memory_order_acquire)) return false;
    *path = (board_ipv4_path_t){.address = ip.ip.addr, .mask = ip.netmask.addr,
        .gateway = ip.gw.addr, .generation = before};
    return true;
}

bool board_ethernet_interface(struct ifreq *interface)
{
    *interface = (struct ifreq){0};
    if (!ethernet || !esp_netif_is_netif_up(ethernet)) return false;
    return esp_netif_get_netif_impl_name(ethernet, interface->ifr_name) == ESP_OK &&
        interface->ifr_name[0] != '\0';
}

void board_enable_boot_entropy(void) { bootloader_random_enable(); }

void board_attach_ethernet(esp_netif_t *net)
{
    ethernet = net;
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, ethernet_link_changed, net));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, got_address, net));
}

#ifndef OGNIVO_CARGO_APP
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
    board_attach_ethernet(net);
    ESP_ERROR_CHECK(esp_eth_start(eth));
}

static void start_uart(uart_port_t port, int tx, int rx, int direction)
{
    const uart_config_t config = {.baud_rate = 9600, .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE, .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE, .source_clk = UART_SCLK_DEFAULT};
    ESP_ERROR_CHECK(uart_param_config(port, &config));
    ESP_ERROR_CHECK(uart_set_pin(port, tx, rx, direction, UART_PIN_NO_CHANGE));
    ports_install_driver(port);
    if (direction >= 0) {
        ESP_ERROR_CHECK(uart_set_mode(port, UART_MODE_RS485_HALF_DUPLEX));
    }
}

void board_hardware_start(void)
{
    board_enable_boot_entropy();
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    start_uart(UART_NUM_1, RS232_TX, RS232_RX, UART_PIN_NO_CHANGE);
    start_uart(UART_NUM_2, RS485_TX, RS485_RX, RS485_DIR);
    start_ethernet();
    board_boot_ready();
}
#endif

void board_boot_ready(void) { diag_event(DIAG_BOOT,true); }

void board_commissioning_unavailable(void)
{
    ESP_LOGW("commissioning", "factory or runtime unavailable, management disabled");
}
