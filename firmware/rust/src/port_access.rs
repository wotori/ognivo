use core::ffi::c_int;
use gateway_core::serial::AccessGate;

static PORT_ACCESS: AccessGate = AccessGate::new();

extern "C" {
    fn port_lock(port: c_int, wait_ms: u32) -> bool;
    fn port_release(port: c_int);
}

#[no_mangle]
pub extern "C" fn port_claim(port: c_int, wait_ms: u32) -> c_int {
    PORT_ACCESS.claim(
        || unsafe { port_lock(port, wait_ms) },
        || unsafe { port_release(port) },
    ) as c_int
}

#[no_mangle]
extern "C" fn port_claim_maintenance(wait_ms: u32) -> bool {
    PORT_ACCESS.claim_maintenance(
        |port| unsafe { port_lock(port.into(), wait_ms) },
        |port| unsafe { port_release(port.into()) },
    )
}

#[no_mangle]
extern "C" fn port_release_maintenance() {
    PORT_ACCESS.release_maintenance(|port| unsafe { port_release(port.into()) });
}
