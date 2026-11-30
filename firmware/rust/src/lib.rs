#![no_std]
extern crate alloc;
mod allocator;
mod settings;

extern "C" {
    fn board_start();
    fn abort() -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

#[no_mangle]
pub extern "C" fn ognivo_start() {
    unsafe { board_start() }
}
mod modbus;
