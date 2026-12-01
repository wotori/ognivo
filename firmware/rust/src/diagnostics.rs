use alloc::vec::Vec;
use core::{
    cell::UnsafeCell,
    ffi::c_int,
    sync::atomic::{AtomicBool, Ordering},
};
use gateway_core::diagnostics::{
    future_checkpoint, Checkpoint, Event, Journal, CHECKPOINT_BYTES, HISTORY_DEPTH,
};
use gateway_core::dry_contacts::{DryContacts, INPUTS};
use gateway_protocol::wss::report::{
    Diagnostic, Level, StartupClock, StartupClockSource, StartupDiagnostics, SupportDryContact,
    DIAGNOSTIC_CODES, DIAG_DRY_CONTACTS,
};

const FIRST_FLUSH_US: i64 = 5_000_000;
const WRITE_INTERVAL_US: i64 = 30_000_000;

struct State {
    dry_contacts: Option<DryContacts>,
    startup: StartupDiagnostics,
    current: Journal<Event, HISTORY_DEPTH>,
    durable: Journal<Event, HISTORY_DEPTH>,
    archived: Journal<Event, HISTORY_DEPTH>,
    read_done: bool,
    read_only: bool,
    sequence: u32,
    pending: u32,
    saved: u32,
    next_attempt: i64,
}

impl State {
    const fn new() -> Self {
        Self {
            dry_contacts: None,
            startup: StartupDiagnostics {
                ethernet_address_ms: None,
                clock: None,
                relay_online_ms: None,
            },
            current: Journal::new(),
            durable: Journal::new(),
            archived: Journal::new(),
            read_done: false,
            read_only: false,
            sequence: 0,
            pending: 0,
            saved: 0,
            next_attempt: FIRST_FLUSH_US,
        }
    }

    fn record(&mut self, event: Event) {
        if event.success {
            match event.code {
                // These values match the adapter's Ethernet and relay diagnostic codes.
                1 => {
                    self.startup
                        .ethernet_address_ms
                        .get_or_insert(event.monotonic_ms);
                }
                2 => {
                    self.startup
                        .relay_online_ms
                        .get_or_insert(event.monotonic_ms);
                }
                _ => (),
            }
        }
        self.current.push(event);
        if event.persistent() {
            self.durable.push(event);
            self.pending = self.pending.wrapping_add(1);
        }
    }

    fn sample_contacts(&mut self, closed: [Option<bool>; INPUTS], now_ms: u64) {
        let edges = self
            .dry_contacts
            .get_or_insert_with(DryContacts::default)
            .sample(closed, now_ms);
        for (codes, edge) in DIAG_DRY_CONTACTS.iter().zip(edges) {
            if let Some(closed) = edge {
                self.record(Event {
                    code: codes[usize::from(closed)],
                    success: true,
                    monotonic_ms: now_ms,
                });
            }
        }
    }

    fn contact_status(&self, now_ms: u64) -> Option<[SupportDryContact; INPUTS]> {
        self.dry_contacts.as_ref().map(|contacts| {
            contacts.status(now_ms).map(|status| SupportDryContact {
                closed: status.closed,
                transitions: status.transitions,
            })
        })
    }

    fn recover(&mut self, history: Option<Checkpoint>, read_only: bool) {
        if let Some(history) = history {
            self.sequence = history.sequence;
            self.archived = history.events;
        }
        self.read_only = read_only;
        self.read_done = true;
    }

    fn checkpoint(&self) -> Option<(Checkpoint, u32)> {
        if !self.read_done || self.read_only || self.pending == self.saved {
            return None;
        }
        let mut events = self.archived;
        for event in self.durable.events() {
            events.push(event);
        }
        Some((
            Checkpoint {
                sequence: self.sequence.wrapping_add(1),
                events,
            },
            self.pending,
        ))
    }

    fn committed(&mut self, sequence: u32, saved: u32) {
        self.sequence = sequence;
        self.saved = saved;
    }
}

struct Events(UnsafeCell<State>);
static EVENTS: Events = Events(UnsafeCell::new(State::new()));
// Every access is protected by the ESP-IDF diagnostic spinlock.
unsafe impl Sync for Events {}

static STORAGE_ENABLED: AtomicBool = AtomicBool::new(false);
static WRITING: AtomicBool = AtomicBool::new(false);

extern "C" {
    fn diagnostics_lock();
    fn diagnostics_unlock();
    fn diagnostics_read(slot: u8, buffer: *mut u8, capacity: usize) -> c_int;
    fn diagnostics_write(slot: u8, bytes: *const u8, len: usize) -> bool;
    fn esp_timer_get_time() -> i64;
}

fn access<T>(operation: impl FnOnce(&mut State) -> T) -> T {
    unsafe {
        diagnostics_lock();
        let result = operation(&mut *EVENTS.0.get());
        diagnostics_unlock();
        result
    }
}

fn monotonic_ms() -> u64 {
    (unsafe { esp_timer_get_time() } / 1_000) as u64
}

pub(crate) fn sample_contacts(closed: [Option<bool>; INPUTS]) {
    access(|state| state.sample_contacts(closed, monotonic_ms()));
}

pub fn contact_status() -> Option<[SupportDryContact; INPUTS]> {
    access(|state| state.contact_status(monotonic_ms()))
}

pub fn startup() -> StartupDiagnostics {
    access(|state| state.startup)
}

pub fn record_ethernet_ready() {
    let now = monotonic_ms();
    access(|state| {
        state.startup.ethernet_address_ms.get_or_insert(now);
    });
}

pub fn record_clock_ready(source: StartupClockSource) {
    let ready_ms = monotonic_ms();
    access(|state| {
        state
            .startup
            .clock
            .get_or_insert(StartupClock { ready_ms, source });
    });
}

struct Writer;
impl Writer {
    fn acquire() -> Option<Self> {
        WRITING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        WRITING.store(false, Ordering::Release);
    }
}

fn read_slot(slot: u8) -> Result<(Option<Checkpoint>, bool), ()> {
    let mut bytes = [0; CHECKPOINT_BYTES];
    let size = unsafe { diagnostics_read(slot, bytes.as_mut_ptr(), bytes.len()) };
    match size {
        -3 => Ok((None, true)),
        -2 | 0 => Ok((None, false)),
        n if n > 0 => {
            let bytes = bytes.get(..n as usize).ok_or(())?;
            Ok((Checkpoint::decode(bytes, slot), future_checkpoint(bytes)))
        }
        _ => Err(()),
    }
}

fn recover() -> Result<(), ()> {
    let (first, first_future) = read_slot(0)?;
    let (second, second_future) = read_slot(1)?;
    let recovered = Checkpoint::newest(first, second);
    access(|state| state.recover(recovered, first_future || second_future));
    Ok(())
}

pub fn initialize() {
    STORAGE_ENABLED.store(true, Ordering::Release);
    if let Some(_writer) = Writer::acquire() {
        let _ = recover();
    }
}

pub fn tick() {
    persist(false);
}

pub fn flush_before_reboot() {
    persist(true);
}

fn persist(force: bool) {
    if !STORAGE_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let Some(_writer) = Writer::acquire() else {
        return;
    };
    let now = unsafe { esp_timer_get_time() };
    let attempt = access(|state| {
        if state.read_only
            || (!force && now < state.next_attempt)
            || (state.read_done && state.pending == state.saved)
        {
            return None;
        }
        state.next_attempt = now.saturating_add(WRITE_INTERVAL_US);
        Some(state.read_done)
    });
    let Some(ready) = attempt else {
        return;
    };
    if !ready && recover().is_err() {
        return;
    }
    let Some((checkpoint, saved)) = access(|state| state.checkpoint()) else {
        return;
    };
    let bytes = checkpoint.encode();
    if unsafe { diagnostics_write((checkpoint.sequence & 1) as u8, bytes.as_ptr(), bytes.len()) } {
        access(|state| state.committed(checkpoint.sequence, saved));
    }
}

#[no_mangle]
pub extern "C" fn diag_event(code: c_int, success: bool) {
    if !(0..DIAGNOSTIC_CODES.len() as c_int).contains(&code) {
        return;
    }
    let event = Event {
        code: code as u8,
        success,
        monotonic_ms: monotonic_ms(),
    };
    access(|state| state.record(event));
}

pub fn events() -> Vec<Diagnostic> {
    latest_events(HISTORY_DEPTH)
}

pub fn latest_events(limit: usize) -> Vec<Diagnostic> {
    let (archived, current) = access(|state| (state.archived, state.current));
    let all = archived
        .events()
        .map(|e| (e, true))
        .chain(current.events().map(|e| (e, false)));
    let skip = (archived.events().count() + current.events().count()).saturating_sub(limit);
    all.skip(skip)
        .map(|(event, previous_boot)| Diagnostic {
            code: DIAGNOSTIC_CODES[usize::from(event.code)].into(),
            level: if event.success {
                Level::Info
            } else {
                Level::Warning
            },
            monotonic_ms: event.monotonic_ms,
            previous_boot,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Event, State};
    use core::sync::atomic::{AtomicBool, Ordering};

    static LOCKED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    extern "C" fn diagnostics_lock() {
        while LOCKED.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }

    #[no_mangle]
    extern "C" fn diagnostics_unlock() {
        LOCKED.store(false, Ordering::Release);
    }

    fn event(code: u8, time: u64) -> Event {
        Event {
            code,
            success: true,
            monotonic_ms: time,
        }
    }

    #[test]
    fn checkpoint_retries_and_preserves_events_received_during_a_write() {
        let (boot, link, sensor, rollback) = (event(0, 1), event(2, 5), event(6, 6), event(9, 7));
        let mut initial = State::new();
        initial.record(boot);
        assert!(initial.checkpoint().is_none());
        initial.recover(None, false);
        initial.record(sensor);
        let (first, token) = initial.checkpoint().unwrap();
        assert!(first.events.events().eq([boot]));
        initial.record(link);
        // A failed write leaves the same slot due, with any subsequent events.
        let (retry, retry_token) = initial.checkpoint().unwrap();
        assert_eq!(retry.sequence, first.sequence);
        assert!(retry.events.events().eq([boot, link]));
        // A concurrent event must still be pending after an older snapshot commits.
        initial.committed(first.sequence, token);
        let (next, next_token) = initial.checkpoint().unwrap();
        assert_eq!(next_token, retry_token);
        assert!(next.events.events().eq([boot, link]));
        initial.committed(next.sequence, next_token);
        assert!(initial.checkpoint().is_none());

        let mut after_reboot = State::new();
        after_reboot.record(rollback);
        after_reboot.recover(Some(next), false);
        assert!(after_reboot.archived.events().eq([boot, link]));
        assert!(after_reboot.current.events().eq([rollback]));
        assert!(after_reboot
            .checkpoint()
            .unwrap()
            .0
            .events
            .events()
            .eq([boot, link, rollback]));
    }

    #[test]
    fn contact_edges_reach_the_current_journal_and_durable_records_stay_compatible() {
        let mut state = State::new();
        assert!(state.contact_status(0).is_none());
        state.recover(None, false);
        state.record(event(0, 0));
        for now in [0, 25, 50] {
            state.sample_contacts([Some(false), Some(true), Some(false)], now);
        }
        for now in [60, 80, 110] {
            state.sample_contacts([Some(true), Some(false), None], now);
        }
        assert!(state
            .current
            .events()
            .eq([event(0, 0), event(11, 110), event(12, 110)]));
        let support = state.contact_status(110).unwrap();
        assert_eq!(
            support.map(|input| input.closed),
            [Some(true), Some(false), None]
        );
        assert_eq!(support.map(|input| input.transitions), [1, 1, 0]);
        assert_eq!(
            state.contact_status(141).unwrap().map(|input| input.closed),
            [None; 3]
        );
        assert!(state
            .checkpoint()
            .unwrap()
            .0
            .events
            .events()
            .eq([event(0, 0)]));
    }

    #[test]
    fn a_future_checkpoint_remains_read_only() {
        let mut state = State::new();
        state.recover(None, true);
        state.record(event(0, 1));
        assert!(state.current.events().eq([event(0, 1)]));
        assert!(state.checkpoint().is_none());
    }

    #[test]
    fn startup_keeps_first_successes_after_the_event_ring_wraps() {
        let mut first_boot = State::new();
        first_boot.recover(None, false);
        first_boot.record(event(1, 400));
        first_boot.record(event(2, 900));
        let (saved, _) = first_boot.checkpoint().unwrap();

        let mut state = State::new();
        state.recover(Some(saved), false);
        assert!(state.startup.ethernet_address_ms.is_none());
        assert!(state.startup.relay_online_ms.is_none());
        state.record(Event {
            success: false,
            ..event(1, 10)
        });
        state.record(event(1, 100));
        state.record(event(2, 200));
        state.record(event(1, 250));
        state.record(event(2, 300));
        for index in 0..64 {
            state.record(event(6, 400 + index));
        }
        assert_eq!(state.startup.ethernet_address_ms, Some(100));
        assert_eq!(state.startup.relay_online_ms, Some(200));
    }
}
