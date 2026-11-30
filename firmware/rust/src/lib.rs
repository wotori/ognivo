#![no_std]
extern crate alloc;
mod allocator;
mod channels;
mod modbus;
mod port_access;
mod settings;
mod wss;

extern "C" {
    fn board_hardware_start();
    fn board_commissioning_unavailable();
    fn identity_init() -> bool;
    fn spool_start();
    fn ports_init();
    fn ports_start();
    fn settings_init() -> bool;
    fn management_start();
    fn service_ap_start();
    fn relay_start();
    fn ota_boot_health();
    fn abort() -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

#[no_mangle]
pub extern "C" fn app_main() {
    // ESP-IDF вызывает app_main один раз из своей главной задачи.
    unsafe {
        board_hardware_start();
        let provisioned = identity_init();
        spool_start();
        ports_init();
        // Настройки применяются до запуска опроса, который может занять UART.
        let management_ready = provisioned && settings_init();
        ota_boot_health();
        ports_start();
        if management_ready {
            management_start();
            service_ap_start();
            relay_start();
        } else {
            board_commissioning_unavailable();
        }
    }
}
