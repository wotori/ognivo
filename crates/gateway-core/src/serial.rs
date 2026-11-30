//! Независимые аренды портов. Вызывающий код сериализует доступ к арбитру.
use core::sync::atomic::{AtomicBool, Ordering};

/// Координирует вход обычных операций и эксклюзивное обслуживание двух UART.
/// Физические блокировки портов остаются у исполнителя.
pub struct AccessGate {
    maintenance: AtomicBool,
}

impl Default for AccessGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AccessGate {
    pub const fn new() -> Self {
        Self {
            maintenance: AtomicBool::new(false),
        }
    }

    pub fn maintenance_pending(&self) -> bool {
        self.maintenance.load(Ordering::Acquire)
    }

    pub fn claim(&self, lock: impl FnOnce() -> bool, unlock: impl FnOnce()) -> bool {
        if self.maintenance.load(Ordering::Acquire) || !lock() {
            return false;
        }
        // Обслуживание могло начаться, пока операция ожидала блокировку UART.
        if self.maintenance.load(Ordering::Acquire) {
            unlock();
            return false;
        }
        true
    }

    pub fn claim_maintenance(
        &self,
        mut lock: impl FnMut(u8) -> bool,
        unlock: impl FnOnce(u8),
    ) -> bool {
        if self
            .maintenance
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        if lock(1) {
            if lock(2) {
                return true;
            }
            unlock(1);
        }
        self.maintenance.store(false, Ordering::Release);
        false
    }

    /// Вызывает та же задача, которая успешно завершила claim_maintenance.
    pub fn release_maintenance(&self, mut unlock: impl FnMut(u8)) {
        unlock(2);
        unlock(1);
        self.maintenance.store(false, Ordering::Release);
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub session: u64,
    pub channel: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Busy,
    Expired,
    Sequence,
    Bounds,
}

#[derive(Clone, Copy)]
struct Lease<K> {
    owner: K,
    end_ms: u64,
    next_incoming_seq: u64,
    next_outgoing_seq: u64,
}

pub struct Arbiter<K = Owner> {
    lease: Option<Lease<K>>,
}

impl<K> Default for Arbiter<K> {
    fn default() -> Self {
        Self { lease: None }
    }
}

impl<K: Copy + Eq> Arbiter<K> {
    pub fn acquire(&mut self, owner: K, now: u64, ttl_ms: u32) -> Result<(), Error> {
        if ttl_ms == 0 || ttl_ms > 60_000 {
            return Err(Error::Bounds);
        }
        if self.lease.is_some_and(|lease| now < lease.end_ms) {
            return Err(Error::Busy);
        }
        self.lease = Some(Lease {
            owner,
            end_ms: now.saturating_add(ttl_ms.into()),
            next_incoming_seq: 0,
            next_outgoing_seq: 0,
        });
        Ok(())
    }
    pub fn owner(&self) -> Option<K> {
        self.lease.map(|lease| lease.owner)
    }

    pub fn release(&mut self) -> bool {
        self.lease.take().is_some()
    }

    pub fn expire(&mut self, now: u64) -> bool {
        self.lease.is_some_and(|lease| now >= lease.end_ms) && self.release()
    }

    pub fn accept(&mut self, owner: K, now: u64, seq: u64, size: usize) -> Result<(), Error> {
        let lease = self.lease.as_mut().ok_or(Error::Expired)?;
        if lease.owner != owner {
            return Err(Error::Busy);
        }
        if now >= lease.end_ms {
            self.lease = None;
            return Err(Error::Expired);
        }
        if size == 0 || size > 4096 {
            self.lease = None;
            return Err(Error::Bounds);
        }
        if seq != lease.next_incoming_seq || seq == u64::MAX {
            self.lease = None;
            return Err(Error::Sequence);
        }
        lease.next_incoming_seq += 1;
        Ok(())
    }

    pub fn next_outgoing_seq(&mut self) -> Option<u64> {
        let lease = self.lease.as_mut()?;
        let seq = lease.next_outgoing_seq;
        lease.next_outgoing_seq = seq.checked_add(1)?;
        Some(seq)
    }
}

impl Arbiter<Owner> {
    pub fn disconnect(&mut self, session: u64) {
        if self
            .lease
            .is_some_and(|lease| lease.owner.session == session)
        {
            self.lease = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Owner = Owner {
        session: 10,
        channel: 1,
    };
    const B: Owner = Owner {
        session: 11,
        channel: 1,
    };
    #[test]
    fn ports_are_independent_and_fenced() {
        let (mut one, mut two) = (Arbiter::default(), Arbiter::default());
        one.acquire(A, 0, 20).unwrap();
        two.acquire(B, 0, 20).unwrap();
        assert_eq!(one.acquire(B, 19, 20), Err(Error::Busy));
        one.accept(A, 1, 0, 10).unwrap();
        assert_eq!(one.accept(A, 2, 0, 10), Err(Error::Sequence));
        one.acquire(B, 3, 20).unwrap();
        one.disconnect(A.session);
        one.accept(B, 4, 0, 1).unwrap();
        assert_eq!(two.accept(B, 20, 0, 1), Err(Error::Expired));
        one.disconnect(B.session);
        assert_eq!(one.accept(B, 5, 1, 1), Err(Error::Expired));
    }

    #[test]
    fn expiration_releases_once_and_a_new_owner_restarts_both_sequences() {
        let mut port = Arbiter::default();
        port.acquire(A, 0, 100).unwrap();
        assert_eq!(port.next_outgoing_seq(), Some(0));
        assert_eq!(port.next_outgoing_seq(), Some(1));
        port.accept(A, 20, 0, 4096).unwrap();
        assert!(!port.expire(99));
        assert!(port.expire(100));
        assert!(!port.expire(101));
        assert!(!port.release());
        port.acquire(B, 101, 100).unwrap();
        assert_eq!(port.owner(), Some(B));
        assert_eq!(port.next_outgoing_seq(), Some(0));
        assert_eq!(port.accept(A, 105, 0, 1), Err(Error::Busy));
        port.accept(B, 105, 0, 1).unwrap();
        assert!(port.release());
    }

    #[test]
    fn maintenance_blocks_new_work_and_unwinds_partial_acquisition() {
        use core::cell::RefCell;
        let gate = AccessGate::new();
        let unlocked = RefCell::new(alloc::vec::Vec::new());
        assert!(!gate.claim_maintenance(
            |port| {
                assert!(!gate.claim(|| panic!("port lock during maintenance"), || {}));
                port == 1
            },
            |port| unlocked.borrow_mut().push(port),
        ));
        assert_eq!(&*unlocked.borrow(), &[1]);
        assert!(gate.claim(|| true, || panic!("unexpected unlock")));

        assert!(gate.claim_maintenance(|_| true, |_| panic!("unexpected unlock")));
        assert!(!gate.claim(|| panic!("port lock during maintenance"), || {}));
        assert!(!gate.claim_maintenance(|_| panic!("second maintenance"), |_| {}));
        gate.release_maintenance(|port| unlocked.borrow_mut().push(port));
        assert_eq!(&*unlocked.borrow(), &[1, 2, 1]);
        assert!(gate.claim(|| true, || panic!("unexpected unlock")));
    }
}

/// Тайминги локального шлюза. Драйвер предоставляет монотонное время и фактические настройки.
pub const RAW_LEASE_MS: u64 = 60_000;
pub const RTU_FIRST_BYTE_MS: u32 = 500;
pub const EXCHANGE_INTERBYTE_MS: u32 = 30;
pub const MAX_TX_MS: u32 = 5_000;

pub struct LineTiming {
    pub baud: u32,
    pub data_bits: u8,
    pub parity: bool,
    pub stop_bits: u8,
}

impl LineTiming {
    fn bits(&self) -> u32 {
        1 + u32::from(self.data_bits) + u32::from(self.parity) + u32::from(self.stop_bits)
    }

    pub fn rtu_gap_ms(&self) -> u32 {
        if self.baud > 19_200 {
            return 2;
        }
        // Дополнительный тик учитывает округление vTaskDelay до границы текущего тика.
        (3500 * self.bits()).div_ceil(self.baud.max(1)) + 1
    }

    pub fn wire_ms(&self, bytes: usize) -> u32 {
        let bits = u64::from(self.bits()).saturating_mul(bytes as u64);
        bits.saturating_mul(1000)
            .div_ceil(u64::from(self.baud.max(1)))
            .try_into()
            .unwrap_or(u32::MAX)
    }

    pub fn allows_write(&self, bytes: usize) -> bool {
        bytes != 0 && self.wire_ms(bytes).saturating_add(50) <= MAX_TX_MS
    }
}

#[cfg(test)]
mod timing_tests {
    use super::*;
    #[test]
    fn slow_lines_bound_writes_and_respect_rtu_silence() {
        let mut line = LineTiming {
            baud: 9600,
            data_bits: 8,
            parity: false,
            stop_bits: 1,
        };
        assert_eq!(line.rtu_gap_ms(), 5);
        assert!(line.allows_write(4096));
        line.baud = 300;
        assert_eq!(line.wire_ms(8), 267);
        assert_eq!(line.rtu_gap_ms(), 118);
        assert!(!line.allows_write(4096));
        line.baud = 115200;
        assert_eq!(line.rtu_gap_ms(), 2);
    }
}
