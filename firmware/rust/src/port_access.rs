use core::{
    ffi::c_int,
    sync::atomic::{AtomicU8, Ordering},
};
use gateway_core::serial::AccessGate;

static PORT_ACCESS: AccessGate = AccessGate::new();
static LINE_FAULTS: AtomicU8 = AtomicU8::new(0);

pub fn set_line_healthy(port: c_int, healthy: bool) {
    let bit = 1 << port;
    if healthy {
        LINE_FAULTS.fetch_and(!bit, Ordering::Release);
    } else {
        LINE_FAULTS.fetch_or(bit, Ordering::Release);
    }
}

extern "C" {
    fn port_lock(port: c_int, wait_ms: u32) -> bool;
    fn port_release(port: c_int);
}

pub fn maintenance_pending() -> bool {
    PORT_ACCESS.maintenance_pending()
}

pub fn claim(port: c_int, wait_ms: u32) -> bool {
    PORT_ACCESS.claim(
        || {
            if !unsafe { port_lock(port, wait_ms) } {
                return false;
            }
            if LINE_FAULTS.load(Ordering::Acquire) & (1 << port) != 0 {
                unsafe { port_release(port) };
                return false;
            }
            true
        },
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
pub(crate) mod tests {
    use super::{Lease, Maintenance, PORT_ACCESS};
    use crate::{
        channels::{Channels, Reply},
        serial_io,
    };
    use core::sync::atomic::{AtomicU32, Ordering};
    use gateway_protocol::wss::{
        serial::{Command, Data, ErrorBody, Mode, Open, ResultState},
        Port,
    };

    static LOCKS: AtomicU32 = AtomicU32::new(0);
    pub(crate) static SCENARIO: std::sync::Mutex<()> = std::sync::Mutex::new(());

    const LINE_ONE: &str = "0d236501-35a3-431e-aaf0-a179c5b5a612";
    const LINE_TWO: &str = "0d236501-35a3-431e-aaf0-a179c5b5a613";

    fn open<'a>(channels: &mut Channels, id: &'a str, port_id: Port, mode: Mode) -> Reply<'a> {
        channels.handle(Command::Open(Open {
            port_id,
            mode,
            channel_id: id,
            lease_ms: 2_000,
        }))
    }

    fn raw_write(seq: u32) -> Data<'static> {
        Data {
            channel_id: LINE_ONE,
            seq,
            data_b64: "AQ==",
            profile_id: None,
        }
    }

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
        let _scenario = SCENARIO.lock().unwrap();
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

    #[test]
    fn wss_port_conflicts_and_maintenance_release_the_right_leases() {
        let _scenario = SCENARIO.lock().unwrap();
        crate::settings::with_bench_config(|| {
            let mut channels = Channels::new(2, 256);
            let raw_tcp = Lease::acquire(1, 0).unwrap();
            assert!(matches!(
                open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                Reply::Error(ErrorBody { code: "busy" })
            ));
            assert!(matches!(
                open(&mut channels, LINE_TWO, Port::Rs485, Mode::Exchange),
                Reply::Opened(_)
            ));
            serial_io::tests::events();
            crate::tcp::tests::assert_busy_modbus_keeps_the_tcp_connection_open();
            drop(raw_tcp);
            assert!(matches!(
                open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                Reply::Opened(_)
            ));
            serial_io::tests::events();
            crate::tcp::tests::assert_busy_raw_leaves_the_uart_untouched();
            assert!(matches!(
                channels.handle(Command::Write(raw_write(0))),
                Reply::Result {
                    status: ResultState::Ok,
                    ..
                }
            ));
            assert!(matches!(
                channels.handle(Command::Write(raw_write(0))),
                Reply::Error(ErrorBody { code: "sequence" })
            ));
            assert_eq!(
                serial_io::tests::events(),
                [serial_io::tests::Event::Write(vec![1])]
            );
            assert_eq!(LOCKS.load(Ordering::Relaxed), 0b100);
            assert!(matches!(
                open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                Reply::Opened(_)
            ));

            // Drive the WSS run-loop tick after maintenance raises its flag and
            // before it takes either UART, without host timing or sleeps.
            assert!(PORT_ACCESS.claim_maintenance(
                |port| {
                    channels.expire();
                    assert!(matches!(
                        open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                        Reply::Error(ErrorBody { code: "busy" })
                    ));
                    port_lock(port.into(), 0)
                },
                |port| port_release(port.into()),
            ));
            assert!(matches!(
                channels.handle(Command::Write(raw_write(0))),
                Reply::Error(ErrorBody { code: "expired" })
            ));
            assert_eq!(LOCKS.load(Ordering::Relaxed), 0b110);
            PORT_ACCESS.release_maintenance(|port| port_release(port.into()));

            assert!(matches!(
                open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                Reply::Opened(_)
            ));
            serial_io::delay(2_000);
            channels.expire();
            assert_eq!(LOCKS.load(Ordering::Relaxed), 0);
            assert!(matches!(
                open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                Reply::Opened(_)
            ));
            drop(channels);

            let mut replacement = Channels::new(2, 256);
            assert!(matches!(
                open(&mut replacement, LINE_TWO, Port::Rs232, Mode::Raw),
                Reply::Opened(_)
            ));
            assert!(matches!(
                replacement.handle(Command::Write(raw_write(0))),
                Reply::Error(ErrorBody { code: "expired" })
            ));
        });
        assert_eq!(LOCKS.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn wss_uart_read_failure_releases_only_the_interrupted_port() {
        use crate::channels::Sample;
        use serial_io::tests::{input, Input};

        let _scenario = SCENARIO.lock().unwrap();
        crate::settings::with_bench_config(|| {
            let mut channels = Channels::new(2, 256);
            assert!(matches!(
                open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                Reply::Opened(_)
            ));
            assert!(matches!(
                open(&mut channels, LINE_TWO, Port::Rs485, Mode::Exchange),
                Reply::Opened(_)
            ));
            input([Input::Quiet, Input::Fault]);
            assert!(channels.sample(0).is_none());
            assert_eq!(LOCKS.load(Ordering::Relaxed), 0b110);
            let interrupted = channels.sample(0).unwrap();
            assert!(
                matches!(interrupted, Sample::Interrupted(channel) if channel == LINE_ONE.as_bytes())
            );
            assert!(channels.sample(0).is_none());
            assert_eq!(LOCKS.load(Ordering::Relaxed), 0b100);
            assert!(matches!(
                channels.handle(Command::Write(raw_write(0))),
                Reply::Error(ErrorBody { code: "expired" })
            ));
            assert!(matches!(
                open(&mut channels, LINE_ONE, Port::Rs232, Mode::Raw),
                Reply::Opened(_)
            ));
            input([Input::Byte(0x44)]);
            assert!(matches!(
                channels.sample(0),
                Some(Sample::Data { seq: 0, .. })
            ));
        });
        assert_eq!(LOCKS.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn wss_rs232_exchange_rejects_partial_and_oversized_replies() {
        use serial_io::tests::{events, input, Event, Input};

        let _scenario = SCENARIO.lock().unwrap();
        crate::settings::with_bench_config(|| {
            let mut channels = Channels::new(1, 256);
            let exchange = || {
                Command::Exchange(Data {
                    profile_id: Some("rs232.idle"),
                    ..raw_write(0)
                })
            };

            for (samples, expected) in [
                (
                    vec![Input::Byte(0x44), Input::Fault],
                    ResultState::UnknownOutcome,
                ),
                (
                    (0..257).map(|_| Input::Byte(0x44)).collect(),
                    ResultState::UnknownOutcome,
                ),
                (
                    (0..256)
                        .map(|_| Input::Byte(0x44))
                        .chain([Input::Quiet])
                        .collect(),
                    ResultState::Ok,
                ),
            ] {
                assert!(matches!(
                    open(&mut channels, LINE_ONE, Port::Rs232, Mode::Exchange),
                    Reply::Opened(_)
                ));
                input(samples);
                let Reply::Result { status, data, .. } = channels.handle(exchange()) else {
                    panic!("expected a correlated serial result");
                };
                assert_eq!(status, expected);
                if status == ResultState::Ok {
                    assert_eq!(
                        data,
                        gateway_protocol::wss::serial::encode_data(&[0x44; 256])
                    );
                } else {
                    assert!(data.is_none());
                    assert_eq!(LOCKS.load(Ordering::Relaxed), 0);
                    assert!(matches!(
                        channels.handle(exchange()),
                        Reply::Error(ErrorBody { code: "expired" })
                    ));
                }
                assert_eq!(
                    events()
                        .into_iter()
                        .filter(|event| matches!(event, Event::Write(_)))
                        .count(),
                    1
                );
            }
        });
        assert_eq!(LOCKS.load(Ordering::Relaxed), 0);
    }
}
