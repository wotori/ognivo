#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_netif.h"
#define ETH_MOSI 11
#define ETH_MISO 12
#define ETH_CLK 13
#define ETH_CS 14
#define ETH_RST 9
#define ETH_IRQ 10
#define SD_CS 4
#define SD_MISO 5
#define SD_MOSI 6
#define SD_CLK 7
#define RS232_TX 1
#define RS232_RX 2
#define RS485_TX 15
#define RS485_RX 16
#define RS485_DIR 17

typedef struct {
    uint32_t address, mask, gateway, generation;
} board_ipv4_path_t;

enum { BOARD_UPLINK_ETHERNET = 0, BOARD_UPLINK_CELLULAR = 1 };
struct ifreq;
bool board_ethernet_interface(struct ifreq *interface);
bool board_uplink_interface(uint8_t uplink, struct ifreq *interface);
bool board_uplink_path(uint8_t uplink, board_ipv4_path_t *path);
void board_uplink_dns(uint8_t uplink, uint32_t servers[2]);
// The modem adapter registers its PPP netif before dialing and keeps it alive.
bool board_attach_cellular(esp_netif_t *net);
bool board_management_socket_allowed(int socket_fd);
void board_hardware_start(void);
void board_enable_boot_entropy(void);
void board_attach_ethernet(esp_netif_t *net);
void board_boot_ready(void);
void board_commissioning_unavailable(void);
