use core::ffi::c_int;
use gateway_core::serial::AccessGate;

static PORT_ACCESS: AccessGate = AccessGate::new();

extern "C" {
    fn port_lock(port: c_int, wait_ms: u32) -> bool;
    fn port_release(port: c_int);
}

pub fn maintenance_pending() -> bool {
    PORT_ACCESS.maintenance_pending()
}

pub fn claim(port: c_int, wait_ms: u32) -> bool {
    PORT_ACCESS.claim(
        || unsafe { port_lock(port, wait_ms) },
        || unsafe { port_release(port) },
    )
}

fn claim_maintenance(wait_ms: u32) -> bool {
    PORT_ACCESS.claim_maintenance(
        |port| unsafe { port_lock(port.into(), wait_ms) },
        |port| unsafe { port_release(port.into()) },
    )
}

fn release_maintenance() {
    PORT_ACCESS.release_maintenance(|port| unsafe { port_release(port.into()) });
}

pub struct Maintenance(core::marker::PhantomData<*mut ()>);

impl Maintenance {
    pub fn acquire(wait_ms: u32) -> Option<Self> {
        claim_maintenance(wait_ms).then(|| Self(core::marker::PhantomData))
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        release_maintenance();
    }
}

pub struct Lease(c_int, core::marker::PhantomData<*mut ()>);

impl Lease {
    pub fn acquire(port: c_int, wait_ms: u32) -> Option<Self> {
        claim(port, wait_ms).then(|| Self(port, core::marker::PhantomData))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        unsafe { port_release(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::{Lease, Maintenance};
    use core::sync::atomic::{AtomicU32, Ordering};

    static LOCKS: AtomicU32 = AtomicU32::new(0);

    #[no_mangle]
    extern "C" fn port_lock(port: i32, _: u32) -> bool {
        let bit = 1 << port;
        LOCKS.fetch_or(bit, Ordering::Relaxed) & bit == 0
    }

    #[no_mangle]
    extern "C" fn port_release(port: i32) {
        let bit = 1 << port;
        assert_ne!(LOCKS.fetch_and(!bit, Ordering::Relaxed) & bit, 0);
    }

    #[test]
    fn a_failed_acquisition_keeps_the_current_owners_locked() {
        let serial = Lease::acquire(2, 0).unwrap();
        assert!(Lease::acquire(2, 0).is_none());
        crate::tcp::tests::assert_busy_modbus_keeps_the_tcp_connection_open();
        assert!(Maintenance::acquire(0).is_none());
        assert_eq!(LOCKS.load(Ordering::Relaxed), 0b100);
        drop(serial);

        let maintenance = Maintenance::acquire(0).unwrap();
        assert!(Maintenance::acquire(0).is_none());
        assert!(Lease::acquire(1, 0).is_none());
        assert!(Lease::acquire(2, 0).is_none());
        assert_eq!(LOCKS.load(Ordering::Relaxed), 0b110);
        drop(maintenance);
        assert_eq!(LOCKS.load(Ordering::Relaxed), 0);
        assert!(Lease::acquire(2, 0).is_some());
    }
}
