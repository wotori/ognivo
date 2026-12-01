# Common checks and packaging for unsigned Secure Boot V2 builds.
check_secure_boot_config() {
    local config=$1 partition_file=$2 option
    for option in \
        CONFIG_SECURE_BOOT=y \
        CONFIG_SECURE_BOOT_V2_ENABLED=y \
        CONFIG_SECURE_BOOT_V2_RSA_ENABLED=y \
        CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y \
        CONFIG_PARTITION_TABLE_OFFSET=0xc000 \
        'CONFIG_MMU_PAGE_MODE="64KB"' \
        "CONFIG_PARTITION_TABLE_CUSTOM_FILENAME=\"$partition_file\""; do
        if ! grep -Fxq "$option" "$config"; then
            printf 'Unexpected Secure Boot configuration. Expected %s in %s.\n' "$option" "$config" >&2
            return 1
        fi
    done
    if grep -Eq '^CONFIG_(SECURE_BOOT_BUILD_SIGNED_BINARIES|SECURE_BOOT_ENABLE_AGGRESSIVE_KEY_REVOKE|SECURE_BOOT_ALLOW_SHORT_APP_PARTITION|BOOTLOADER_APP_ANTI_ROLLBACK|SECURE_FLASH_ENC_ENABLED)=y$' "$config"; then
        printf 'Unexpected signing, padding, revocation, rollback or encryption option in %s.\n' "$config" >&2
        return 1
    fi
}

package_secure_boot() {
    local out=$1 sdk_build=$2 app=$3 loader_size app_size
    loader_size=$(wc -c < "$sdk_build/bootloader/bootloader.bin")
    app_size=$(wc -c < "$app")
    if (( loader_size == 0 || loader_size % 4096 || loader_size + 4096 > 0xc000 ||
          app_size == 0 || app_size % 65536 || app_size + 4096 > 0x400000 )); then
        printf '%s\n' 'Secure Boot loader or application lacks padding or exceeds its region with a signature.' >&2
        return 1
    fi
    mkdir -p "$out"
    cp "$sdk_build/bootloader/bootloader.bin" "$out/bootloader-unsigned.bin"
    cp "$app" "$out/app-unsigned.bin"
    cp "$sdk_build/partition_table/partition-table.bin" "$out/partition-table.bin"
    cp "$sdk_build/ota_data_initial.bin" "$out/ota-data-initial.bin"
    (cd "$out" && shasum -a 256 bootloader-unsigned.bin app-unsigned.bin \
        partition-table.bin ota-data-initial.bin > SHA256SUMS)
    printf '%s\n' "$out"
}
