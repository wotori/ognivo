use super::{
    card_journal::{Block, Error, Journal, Medium, CAPACITY},
    Record,
};
use core::{
    ffi::c_int,
    sync::atomic::{AtomicU32, Ordering},
};

const PRESENT: u32 = 1 << 31;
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

pub(super) fn usage() -> (u16, u16) {
    let state = QUEUE_STATE.load(Ordering::Acquire);
    if state & PRESENT == 0 {
        return (0, 0);
    }
    (CAPACITY as u16, (state & !PRESENT) as u16)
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
    pub(super) const fn new(enabled: bool) -> Self {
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
                self.disconnect();
            }
            return;
        }
        let Ok(size) = usize::try_from(unsafe { spool_sd_open() }) else {
            return;
        };
        match Journal::open(&mut Sd, size, || {
            let mut id = [0; 16];
            crate::identity::fill_random(&mut id);
            id
        }) {
            Ok(journal) => {
                self.journal = Some(journal);
                self.publish();
            }
            Err(_) => self.disconnect(),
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
                self.disconnect();
                Front::Empty
            }
        }
    }

    pub(super) fn pop(&mut self) -> bool {
        let Some(journal) = &mut self.journal else {
            return false;
        };
        if journal.pop(&mut Sd).is_err() {
            self.disconnect();
            return false;
        }
        self.publish();
        true
    }

    fn append(&mut self, record: Record, retry: bool) -> Result<(), Error> {
        let journal = self.journal.as_mut().ok_or(Error::Io)?;
        let saved = journal.append(&mut Sd, record, retry);
        match saved {
            Ok(()) => self.publish(),
            Err(Error::Full) => (),
            Err(_) => self.disconnect(),
        }
        saved
    }

    fn disconnect(&mut self) {
        self.journal = None;
        self.publish();
        unsafe { spool_sd_close() };
    }

    fn publish(&self) {
        let state = self.journal.map_or(0, |journal| PRESENT | journal.len());
        QUEUE_STATE.store(state, Ordering::Release);
    }
}
