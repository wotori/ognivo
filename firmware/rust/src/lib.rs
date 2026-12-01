#![cfg_attr(not(feature = "idf-std"), no_std)]
extern crate alloc;
#[cfg(not(feature = "idf-std"))]
mod allocator;
mod channels;
mod command_store;
mod commands;
mod connections;
mod crypto;
mod diagnostics;
mod dns;
mod enrollment;
mod identity;
mod manifest;
mod modbus;
mod ota;
mod port_access;
mod reports;
mod rotation;
mod serial_io;
mod service;
mod settings;
mod tcp;
mod telemetry;
mod time_bootstrap;
mod uplink;
mod web_access;
mod web_api;
mod wss;

static MAINTENANCE_ACTIVITY: gateway_core::maintenance::ActivityGate =
    gateway_core::maintenance::ActivityGate::new();

extern "C" {
    #[cfg(not(feature = "idf-std"))]
    fn board_hardware_start();
    fn board_commissioning_unavailable();
    fn ports_init();
    fn settings_init() -> bool;
    fn management_start();
    fn service_ap_start();
    #[cfg(not(feature = "idf-std"))]
    fn abort() -> !;
}

#[cfg(not(feature = "idf-std"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

#[cfg(not(feature = "idf-std"))]
#[no_mangle]
pub extern "C" fn app_main() {
    // ESP-IDF calls app_main once, after FreeRTOS startup.
    unsafe {
        board_hardware_start();
        start_services();
    }
}

/// Reports all three dry-contact readings from an industrial board task.
/// Use a 10 ms sampling interval. A failed channel is reported as `None`.
/// The adapter maps a closed contact to `Some(true)` independently of GPIO polarity.
pub fn sample_dry_contacts(closed: [Option<bool>; gateway_core::dry_contacts::INPUTS]) {
    diagnostics::sample_contacts(closed);
}

/// Starts the firmware after board initialization.
///
/// # Safety
///
/// Call once with NVS, both UARTs and the Ethernet netif initialized. The
/// hardware resources must outlive the firmware services.
pub unsafe fn start_services() {
    unsafe {
        let provisioned = identity::start();
        telemetry::start(provisioned);
        ports_init();
        // Настройки применяются до запуска опроса, который может занять UART.
        let management_ready = provisioned && settings_init();
        ota::initialize();
        tcp::start(!provisioned);
        if management_ready {
            management_start();
            service_ap_start();
        }
        // A trial image is accepted after the local management listener
        // starts successfully. The relay and update operations wait for it.
        ota::boot_health(management_ready);
        if management_ready {
            connections::start();
            wss::start();
        } else {
            board_commissioning_unavailable();
        }
    }
}
