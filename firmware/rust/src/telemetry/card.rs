use super::{
    card_journal::{Block, Error, Journal, Medium, CAPACITY},
    Record,
};
use core::{
    ffi::c_int,
    sync::atomic::{AtomicU32, Ordering},
};
use gateway_protocol::wss::report::{MicroSdState, SupportMicroSd};

const STATE_SHIFT: u32 = 16;
const STORAGE_STATES: [MicroSdState; 5] = [
    MicroSdState::Disabled,
    MicroSdState::Unavailable,
    MicroSdState::Ready,
    MicroSdState::InvalidJournal,
    MicroSdState::IoError,
];
const POLL_INTERVAL_US: i64 = 5_000_000;
static QUEUE_STATE: AtomicU32 = AtomicU32::new(0);

extern "C" {
    fn spool_sd_open() -> c_int;
    fn spool_sd_close();
    fn spool_sd_present() -> bool;
    fn spool_sd_read(block: u32, out: &mut Block) -> bool;
    fn spool_sd_write(block: u32, data: &Block) -> bool;
    fn spool_sd_tag(bytes: *const u8, size: usize, out: &mut [u8; 32]) -> bool;
}

pub(super) fn usage() -> SupportMicroSd {
    let snapshot = QUEUE_STATE.load(Ordering::Acquire);
    let state = STORAGE_STATES[(snapshot >> STATE_SHIFT) as usize];
    let ready = state == MicroSdState::Ready;
    SupportMicroSd {
        state,
        capacity: if ready { CAPACITY as u16 } else { 0 },
        queued: ready.then_some(snapshot as u16),
    }
}

// A reader observes the state and its queue length together, without SD I/O.
fn publish(state: MicroSdState, queued: u32) {
    let state = state as u32;
    QUEUE_STATE.store((state << STATE_SHIFT) | queued, Ordering::Release);
}

struct Sd;

impl Medium for Sd {
    fn read(&mut self, block: u32, out: &mut Block) -> Result<(), Error> {
        unsafe { spool_sd_read(block, out) }
            .then_some(())
            .ok_or(Error::Io)
    }

    fn write(&mut self, block: u32, data: &Block) -> Result<(), Error> {
        unsafe { spool_sd_write(block, data) }
            .then_some(())
            .ok_or(Error::Io)
    }

    fn tag(&mut self, bytes: &[u8]) -> Option<[u8; 32]> {
        let mut tag = [0; 32];
        unsafe { spool_sd_tag(bytes.as_ptr(), bytes.len(), &mut tag) }.then_some(tag)
    }
}

pub(super) struct Card {
    enabled: bool,
    journal: Option<Journal>,
    deferred: Option<Record>,
    poll_at: i64,
}

pub(super) enum Front {
    Empty,
    Damaged,
    Sample(Record),
}

impl Card {
    pub(super) fn new(enabled: bool) -> Self {
        publish(
            if enabled {
                MicroSdState::Unavailable
            } else {
                MicroSdState::Disabled
            },
            0,
        );
        Self {
            enabled,
            journal: None,
            deferred: None,
            poll_at: 0,
        }
    }

    pub(super) fn poll(&mut self, now: i64) {
        if !self.enabled || now < self.poll_at {
            return;
        }
        self.poll_at = now.saturating_add(POLL_INTERVAL_US);
        if self.journal.is_some() {
            if !unsafe { spool_sd_present() } {
                self.disconnect(MicroSdState::Unavailable);
            }
            return;
        }
        let Ok(size) = usize::try_from(unsafe { spool_sd_open() }) else {
            publish(MicroSdState::Unavailable, 0);
            return;
        };
        match Journal::open(&mut Sd, size, || {
            let mut id = [0; 16];
            crate::identity::fill_random(&mut id);
            id
        }) {
            Ok(journal) => {
                publish(MicroSdState::Ready, journal.len());
                self.journal = Some(journal);
            }
            Err(Error::Format) => self.disconnect(MicroSdState::InvalidJournal),
            Err(_) => self.disconnect(MicroSdState::IoError),
        }
    }

    pub(super) fn enqueue(&mut self, record: Record) -> bool {
        if self.deferred.is_some() || self.journal.is_none() {
            return false;
        }
        match self.append(record, false) {
            Ok(()) => true,
            Err(Error::Full) => false,
            Err(_) => {
                self.deferred = Some(record);
                true
            }
        }
    }

    pub(super) fn deferred(&self) -> Option<Record> {
        self.deferred
    }

    pub(super) fn clear_deferred(&mut self) {
        self.deferred = None;
    }

    pub(super) fn retry_deferred(&mut self) {
        if let Some(record) = self.deferred.filter(|_| self.journal.is_some()) {
            if self.append(record, true).is_ok() {
                self.clear_deferred();
            }
        }
    }

    pub(super) fn front(&mut self) -> Front {
        let Some(journal) = &self.journal else {
            return Front::Empty;
        };
        match journal.front(&mut Sd) {
            Ok(Some(record)) => Front::Sample(record),
            Ok(None) => Front::Empty,
            Err(Error::Damaged) => Front::Damaged,
            Err(_) => {
                self.disconnect(MicroSdState::IoError);
                Front::Empty
            }
        }
    }

    pub(super) fn pop(&mut self) -> bool {
        let Some(journal) = &mut self.journal else {
            return false;
        };
        if journal.pop(&mut Sd).is_err() {
            self.disconnect(MicroSdState::IoError);
            return false;
        }
        publish(MicroSdState::Ready, journal.len());
        true
    }

    fn append(&mut self, record: Record, retry: bool) -> Result<(), Error> {
        let journal = self.journal.as_mut().ok_or(Error::Io)?;
        let saved = journal.append(&mut Sd, record, retry);
        match saved {
            Ok(()) => publish(MicroSdState::Ready, journal.len()),
            Err(Error::Full) => (),
            Err(_) => self.disconnect(MicroSdState::IoError),
        }
        saved
    }

    fn disconnect(&mut self, state: MicroSdState) {
        self.journal = None;
        publish(state, 0);
        unsafe { spool_sd_close() };
    }
}

#[cfg(test)]
mod tests {
    use super::super::Sample;
    use super::*;
    use core::slice;
    use std::{sync::Mutex, vec::Vec};

    struct Disk {
        blocks: Vec<Block>,
        inserted: bool,
        fail_write: bool,
        owner: u8,
    }

    static DISK: Mutex<Disk> = Mutex::new(Disk {
        blocks: Vec::new(),
        inserted: false,
        fail_write: false,
        owner: 0,
    });

    #[no_mangle]
    extern "C" fn spool_sd_open() -> c_int {
        let disk = DISK.lock().unwrap();
        if disk.inserted {
            (disk.blocks.len() * 512) as c_int
        } else {
            -1
        }
    }

    #[no_mangle]
    extern "C" fn spool_sd_close() {}

    #[no_mangle]
    extern "C" fn spool_sd_present() -> bool {
        DISK.lock().unwrap().inserted
    }

    #[no_mangle]
    extern "C" fn spool_sd_read(block: u32, out: &mut Block) -> bool {
        let disk = DISK.lock().unwrap();
        if !disk.inserted {
            return false;
        }
        disk.blocks.get(block as usize).is_some_and(|data| {
            *out = *data;
            true
        })
    }

    #[no_mangle]
    extern "C" fn spool_sd_write(block: u32, data: &Block) -> bool {
        let mut disk = DISK.lock().unwrap();
        if !disk.inserted || disk.fail_write {
            return false;
        }
        let index = block as usize;
        if index == disk.blocks.len() {
            disk.blocks.push(*data);
        } else {
            disk.blocks[index] = *data;
        }
        true
    }

    #[no_mangle]
    extern "C" fn spool_sd_tag(bytes: *const u8, size: usize, out: &mut [u8; 32]) -> bool {
        let bytes = unsafe { slice::from_raw_parts(bytes, size) };
        out.fill(DISK.lock().unwrap().owner);
        out[..2].copy_from_slice(&gateway_protocol::modbus::crc16(bytes).to_le_bytes());
        true
    }

    fn assert_usage(state: MicroSdState, queued: Option<u16>) {
        let usage = usage();
        assert_eq!(usage.state, state);
        assert_eq!(usage.queued, queued);
        assert_eq!(
            usage.capacity,
            if state == MicroSdState::Ready {
                CAPACITY as u16
            } else {
                0
            }
        );
    }

    #[test]
    fn reports_card_queue_and_survives_mount_removal_foreign_journal_and_io_failure() {
        Card::new(false);
        assert_usage(MicroSdState::Disabled, None);
        let mut card = Card::new(true);
        let poll = POLL_INTERVAL_US;
        card.poll(0);
        assert_usage(MicroSdState::Unavailable, None);
        DISK.lock().unwrap().inserted = true;
        card.poll(poll);
        assert_usage(MicroSdState::Ready, Some(0));
        let mut record = Record {
            id: *b"148f6c34-81a3-4763-a57d-f90af42e0da0\0",
            boot: *b"b56c6e4e-b0b6-479f-8d27-07aafe94a92f\0",
            sample: Sample {
                monotonic: 1,
                utc: 0,
                temperature: 223,
                humidity: 571,
                quality: 0,
            },
        };
        assert!(card.enqueue(record));
        assert_usage(MicroSdState::Ready, Some(1));
        DISK.lock().unwrap().inserted = false;
        card.poll(2 * poll);
        assert_usage(MicroSdState::Unavailable, None);

        let saved = {
            let mut disk = DISK.lock().unwrap();
            disk.inserted = true;
            disk.owner = 1;
            disk.blocks.clone()
        };
        card.poll(3 * poll);
        assert_usage(MicroSdState::InvalidJournal, None);
        {
            let mut disk = DISK.lock().unwrap();
            assert_eq!(disk.blocks, saved);
            disk.owner = 0;
        }
        card.poll(4 * poll);
        assert_usage(MicroSdState::Ready, Some(1));
        assert!(matches!(card.front(), Front::Sample(previous) if previous == record));

        DISK.lock().unwrap().fail_write = true;
        record.id = *b"a670f2c1-c027-4433-a6f3-05cbe2af55b4\0";
        assert!(card.enqueue(record));
        assert_usage(MicroSdState::IoError, None);
        DISK.lock().unwrap().fail_write = false;
        card.poll(5 * poll);
        card.retry_deferred();
        assert!(card.deferred().is_none());
        assert_usage(MicroSdState::Ready, Some(2));
        assert!(card.pop());
        assert!(matches!(card.front(), Front::Sample(previous) if previous == record));
    }
}
