#include "board.h"
#include "identity.h"
#include "driver/sdspi_host.h"
#include "driver/spi_master.h"
#include "esp_vfs_fat.h"
#include "esp_private/sdmmc_common.h"
#include "mbedtls/md.h"
#include "sdmmc_cmd.h"
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MOUNT_PATH "/ogsd"
#define QUEUE_PATH MOUNT_PATH "/OGNIVO.Q1"
#define BLOCK_BYTES 512

// The telemetry task is the sole owner of the mount and descriptor.
static sdmmc_card_t *card;
static int queue_fd = -1;
static bool bus_ready;

void spool_sd_close(void)
{
    // Writes are explicitly synced. Unregister the descriptor with the mount
    // so f_close cannot flush a failed write to a card that was just swapped.
    queue_fd = -1;
    if (card) {
        esp_vfs_fat_sdcard_unmount(MOUNT_PATH, card);
        card = NULL;
    }
}

bool spool_sd_present(void)
{
    sdmmc_cid_t cid = {0};
    return card && sdmmc_send_cmd_send_cid(card, &cid) == ESP_OK &&
        cid.mfg_id == card->cid.mfg_id && cid.oem_id == card->cid.oem_id &&
        cid.serial == card->cid.serial && cid.date == card->cid.date &&
        cid.revision == card->cid.revision && memcmp(cid.name, card->cid.name, sizeof(cid.name)) == 0;
}

int spool_sd_open(void)
{
    if (!bus_ready) {
        const spi_bus_config_t bus = {
            .mosi_io_num = SD_MOSI, .miso_io_num = SD_MISO, .sclk_io_num = SD_CLK,
            .quadwp_io_num = -1, .quadhd_io_num = -1, .max_transfer_sz = 4096,
        };
        if (spi_bus_initialize(SPI3_HOST, &bus, SPI_DMA_CH_AUTO) != ESP_OK) return -1;
        bus_ready = true;
    }
    sdmmc_host_t host = SDSPI_HOST_DEFAULT();
    host.slot = SPI3_HOST;
    sdspi_device_config_t device = SDSPI_DEVICE_CONFIG_DEFAULT();
    device.host_id = SPI3_HOST;
    device.gpio_cs = SD_CS;
    const esp_vfs_fat_sdmmc_mount_config_t config = {
        .max_files = 1,
        .format_if_mount_failed = false,
        .disk_status_check_enable = true,
    };
    sdmmc_card_t *mounted = NULL;
    if (esp_vfs_fat_sdspi_mount(MOUNT_PATH, &host, &device, &config, &mounted) != ESP_OK) return -1;
    card = mounted;
    if (spool_sd_present()) queue_fd = open(QUEUE_PATH, O_RDWR | O_CREAT, 0600);
    struct stat info;
    if (queue_fd >= 0 && fstat(queue_fd, &info) == 0 && info.st_size >= 0 && info.st_size <= INT_MAX) {
        return (int)info.st_size;
    }
    spool_sd_close();
    return -1;
}

static bool seek_block(uint32_t block, off_t required)
{
    off_t offset = (off_t)block * BLOCK_BYTES;
    struct stat info;
    return spool_sd_present() && fstat(queue_fd, &info) == 0 &&
        info.st_size >= offset + required && lseek(queue_fd, offset, SEEK_SET) == offset;
}

bool spool_sd_read(uint32_t block, uint8_t *out)
{
    return seek_block(block, BLOCK_BYTES) && read(queue_fd, out, BLOCK_BYTES) == BLOCK_BYTES;
}

bool spool_sd_write(uint32_t block, const uint8_t *bytes)
{
    return seek_block(block, 0) &&
        write(queue_fd, bytes, BLOCK_BYTES) == BLOCK_BYTES && fsync(queue_fd) == 0;
}

bool spool_sd_tag(const uint8_t *bytes, size_t length, uint8_t *out)
{
    static uint8_t key[32];
    static bool key_ready;
    const mbedtls_md_info_t *sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!sha256 || !unit.local_key[0]) return false;
    if (!key_ready) {
        const char domain[] = "ognivo-sd-telemetry-v1";
        key_ready = mbedtls_md_hmac(sha256, (const uint8_t *)unit.local_key, strlen(unit.local_key),
            (const uint8_t *)domain, sizeof(domain) - 1, key) == 0;
    }
    return key_ready && mbedtls_md_hmac(sha256, key, sizeof(key), bytes, length, out) == 0;
}
