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

pub struct Maintenance(core::marker::PhantomData<*mut ()>);

impl Maintenance {
    pub fn acquire(wait_ms: u32) -> Option<Self> {
        port_claim_maintenance(wait_ms).then_some(Self(core::marker::PhantomData))
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        port_release_maintenance();
    }
}

use gateway_core::serial::{LineTiming, EXCHANGE_INTERBYTE_MS, RAW_LEASE_MS, RTU_FIRST_BYTE_MS};

#[repr(C)]
pub struct PortTiming {
    baud: u32,
    data_bits: u8,
    parity: u8,
    stop_bits: u8,
}

impl PortTiming {
    fn line(&self) -> LineTiming {
        LineTiming {
            baud: self.baud,
            data_bits: self.data_bits,
            parity: self.parity != 0,
            stop_bits: self.stop_bits,
        }
    }
}

#[no_mangle]
extern "C" fn ognivo_port_raw_deadline(now_us: i64) -> i64 {
    now_us.saturating_add(RAW_LEASE_MS as i64 * 1000)
}

#[no_mangle]
extern "C" fn ognivo_port_rtu_gap(line: &PortTiming) -> u32 {
    line.line().rtu_gap_ms()
}

#[no_mangle]
extern "C" fn ognivo_port_write_fits(line: &PortTiming, bytes: usize) -> bool {
    line.line().allows_write(bytes)
}

#[no_mangle]
extern "C" fn ognivo_port_first_byte_ms() -> u32 {
    RTU_FIRST_BYTE_MS
}

#[no_mangle]
extern "C" fn ognivo_port_exchange_gap() -> u32 {
    EXCHANGE_INTERBYTE_MS
}
