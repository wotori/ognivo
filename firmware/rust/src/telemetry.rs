mod card;
mod card_journal;

use crate::identity;
use core::{
    cell::UnsafeCell,
    ffi::{c_int, c_void},
    marker::PhantomData,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};
use gateway_core::telemetry::{Queue, Slot};
use gateway_protocol::wss::{
    report::{Measurement, MeasurementQuality, SupportTelemetryStorage, TelemetryBatch},
    uuid,
};

const SLOTS: usize = 96;
const BATCH: usize = 4;
const RESERVED_ERRORS: usize = 8;
const SAMPLE_BYTES: usize = 21;
const RECORD_BYTES: usize = 104;
const RETRY_INTERVAL_MS: u32 = 1_000;
const RETRY_SLOTS_PER_INTERVAL: usize = 4;

extern "C" {
    fn esp_timer_get_time() -> i64;
    fn spool_open(capacity: u32, sample_size: usize) -> bool;
    fn spool_spawn(writer: extern "C" fn(*mut c_void), use_card: bool);
    fn spool_push_sample(sample: &[u8; SAMPLE_BYTES]) -> bool;
    fn spool_wait_sample(sample: &mut [u8; SAMPLE_BYTES], wait_ms: u32) -> bool;
    fn spool_lock(wait_ms: u32) -> bool;
    fn spool_unlock();
    fn spool_read_slot(slot: u32, record: &mut [u8; RECORD_BYTES], size: usize) -> c_int;
    fn spool_write_slot(slot: u32, record: &[u8; RECORD_BYTES], size: usize) -> bool;
    fn spool_erase_slot(slot: u32) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sample {
    monotonic: i64,
    utc: i64,
    temperature: i16,
    humidity: u16,
    quality: u8,
}

impl Sample {
    fn encode(self) -> [u8; SAMPLE_BYTES] {
        let mut out = [0; SAMPLE_BYTES];
        out[0..8].copy_from_slice(&self.monotonic.to_le_bytes());
        out[8..16].copy_from_slice(&self.utc.to_le_bytes());
        out[16..18].copy_from_slice(&self.temperature.to_le_bytes());
        out[18..20].copy_from_slice(&self.humidity.to_le_bytes());
        out[20] = self.quality;
        out
    }

    fn decode(data: &[u8; SAMPLE_BYTES]) -> Option<Self> {
        let sample = Self {
            monotonic: i64::from_le_bytes(data[0..8].try_into().ok()?),
            utc: i64::from_le_bytes(data[8..16].try_into().ok()?),
            temperature: i16::from_le_bytes(data[16..18].try_into().ok()?),
            humidity: u16::from_le_bytes(data[18..20].try_into().ok()?),
            quality: data[20],
        };
        (sample.monotonic >= 0
            && sample.utc >= 0
            && sample.quality <= 1
            && sample.humidity <= 1_000
            && (-400..=1250).contains(&sample.temperature))
        .then_some(sample)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    id: [u8; 37],
    boot: [u8; 37],
    sample: Sample,
}

impl Record {
    fn encode(self) -> [u8; RECORD_BYTES] {
        // Schema 1 is the historical 104-byte C blob. Keep its padding and
        // field offsets while serializing only initialized bytes.
        let mut out = [0; RECORD_BYTES];
        out[..4].copy_from_slice(&1_u32.to_le_bytes());
        out[4..41].copy_from_slice(&self.id);
        out[41..78].copy_from_slice(&self.boot);
        out[80..101].copy_from_slice(&self.sample.encode());
        out
    }

    fn decode(data: &[u8; RECORD_BYTES]) -> Option<Self> {
        if data[..4] != 1_u32.to_le_bytes() {
            return None;
        }
        let id = data[4..41].try_into().ok()?;
        let boot = data[41..78].try_into().ok()?;
        record_id(&id)?;
        record_id(&boot)?;
        let sample = Sample::decode(data[80..101].try_into().ok()?)?;
        Some(Self { id, boot, sample })
    }
}

type SpoolQueue = Queue<Record, SLOTS, BATCH>;
struct Spool(UnsafeCell<SpoolQueue>);

// The ESP-IDF mutex protects all queue and flash operations.
unsafe impl Sync for Spool {}
static SPOOL: Spool = Spool(UnsafeCell::new(Queue::new()));
static STORAGE_OPEN: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU32 = AtomicU32::new(0);

struct Access(PhantomData<*mut ()>);

impl Access {
    fn take(wait_ms: u32) -> Option<Self> {
        unsafe { spool_lock(wait_ms) }.then(|| Self(PhantomData))
    }

    fn queue(&mut self) -> &mut SpoolQueue {
        unsafe { &mut *SPOOL.0.get() }
    }
}

impl Drop for Access {
    fn drop(&mut self) {
        unsafe { spool_unlock() };
    }
}

fn record_id(bytes: &[u8; 37]) -> Option<&str> {
    (bytes[36] == 0)
        .then(|| core::str::from_utf8(&bytes[..36]).ok())
        .flatten()
        .filter(|id| uuid(id))
}

fn lose() {
    let _ = DROPPED.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
        Some(count.saturating_add(1))
    });
}

pub fn queue_usage() -> SupportTelemetryStorage {
    let (nvs_capacity, nvs_queued) = if STORAGE_OPEN.load(Ordering::Acquire) {
        Access::take(0).map_or((SLOTS as u16, None), |mut access| {
            let queue = access.queue();
            (queue.capacity() as u16, Some(queue.occupied() as u16))
        })
    } else {
        (0, None)
    };
    SupportTelemetryStorage {
        nvs_capacity,
        nvs_queued,
        microsd: card::usage(),
    }
}

#[no_mangle]
extern "C" fn spool_dropped() -> u32 {
    DROPPED.load(Ordering::Relaxed)
}

pub fn start(use_card: bool) {
    if !unsafe { spool_open(8, SAMPLE_BYTES) } {
        return;
    }
    let Some(mut access) = Access::take(u32::MAX) else {
        return;
    };
    let queue = access.queue();
    for slot in 0..SLOTS {
        queue.set(slot, load_slot(slot));
    }
    drop(access);
    STORAGE_OPEN.store(true, Ordering::Release);
    unsafe { spool_spawn(writer, use_card) };
}

fn load_slot(slot: usize) -> Slot<Record> {
    let mut bytes = [0; RECORD_BYTES];
    match unsafe { spool_read_slot(slot as u32, &mut bytes, RECORD_BYTES) } {
        0 => Slot::Empty,
        1 => Record::decode(&bytes).map_or(Slot::Unrecognized, Slot::Ready),
        -2 => Slot::Unrecognized,
        _ => Slot::Unreadable,
    }
}

fn write_pending(queue: &mut SpoolQueue, slot: usize, record: Record) {
    let bytes = record.encode();
    if unsafe { spool_write_slot(slot as u32, &bytes, bytes.len()) } {
        queue.set(slot, Slot::Ready(record));
    }
}

fn recover(queue: &mut SpoolQueue, cursor: &mut usize) {
    let mut attempts = 0;
    for _ in 0..SLOTS {
        let slot = *cursor;
        *cursor = (*cursor + 1) % SLOTS;
        match queue.slot(slot) {
            Slot::Unreadable => queue.set(slot, load_slot(slot)),
            Slot::Pending(record) => write_pending(queue, slot, record),
            _ => continue,
        }
        attempts += 1;
        if attempts == RETRY_SLOTS_PER_INTERVAL {
            break;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Staged {
    Stored,
    Pending,
    Full,
}

fn stage(queue: &mut SpoolQueue, record: Record, find_existing: bool) -> Staged {
    if find_existing {
        for slot in 0..SLOTS {
            match queue.slot(slot) {
                Slot::Ready(previous) if previous.id == record.id => return Staged::Stored,
                Slot::Pending(previous) if previous.id == record.id => return Staged::Pending,
                _ => (),
            }
        }
    }
    let reserved = if record.sample.quality == 0 {
        RESERVED_ERRORS
    } else {
        0
    };
    let Some(slot) = queue.slot_for(reserved) else {
        return Staged::Full;
    };
    queue.set(slot, Slot::Pending(record));
    write_pending(queue, slot, record);
    if matches!(queue.slot(slot), Slot::Ready(_)) {
        Staged::Stored
    } else {
        Staged::Pending
    }
}

fn stage_record(record: Record, find_existing: bool) -> Staged {
    Access::take(u32::MAX).map_or(Staged::Full, |mut access| {
        stage(access.queue(), record, find_existing)
    })
}

fn service_card(card: &mut card::Card, now: i64) {
    // Card transfers can block during removal; keep the NVS queue available.
    card.poll(now);
    if let Some(record) = card.deferred() {
        if stage_record(record, true) == Staged::Full {
            card.retry_deferred();
        } else {
            card.clear_deferred();
        }
    }
    match card.front() {
        card::Front::Sample(record) => {
            if stage_record(record, true) == Staged::Stored {
                card.pop();
            }
        }
        card::Front::Damaged => {
            if card.pop() {
                lose();
            }
        }
        card::Front::Empty => (),
    }
}

extern "C" fn writer(use_card: *mut c_void) {
    let mut bytes = [0; SAMPLE_BYTES];
    let mut card = card::Card::new(!use_card.is_null());
    let mut cursor = 0;
    let mut retry_at = 0;
    loop {
        let received = unsafe { spool_wait_sample(&mut bytes, RETRY_INTERVAL_MS) };
        let now = unsafe { esp_timer_get_time() };
        if now >= retry_at {
            if let Some(mut access) = Access::take(u32::MAX) {
                recover(access.queue(), &mut cursor);
            }
            service_card(&mut card, now);
            retry_at = now.saturating_add(i64::from(RETRY_INTERVAL_MS) * 1_000);
        }
        if !received {
            continue;
        }
        let Some(sample) = Sample::decode(&bytes) else {
            lose();
            continue;
        };
        let record = Record {
            id: identity::uuid(),
            boot: identity::boot_id(),
            sample,
        };
        if stage_record(record, false) == Staged::Full && !card.enqueue(record) {
            lose();
        }
    }
}

pub fn sample(reading: Option<(i16, u16)>) {
    let (temperature, humidity) = reading.unwrap_or_default();
    let sample = Sample {
        monotonic: unsafe { esp_timer_get_time() } / 1000,
        utc: identity::utc().unwrap_or(0),
        temperature,
        humidity,
        quality: u8::from(reading.is_none()),
    };
    if !unsafe { spool_push_sample(&sample.encode()) } {
        lose();
    }
}

pub fn offer() -> Option<TelemetryBatch> {
    let mut access = Access::take(100)?;
    let batch = access.queue().offer();
    drop(access);
    if batch.iter().all(Option::is_none) {
        return None;
    }
    let records = batch
        .into_iter()
        .flatten()
        .map(|record| {
            let sample = record.sample;
            let good = sample.quality == 0;
            Some(Measurement {
                record_id: record_id(&record.id)?.into(),
                boot_id: record_id(&record.boot)?.into(),
                profile_id: "sht30".into(),
                unit_id: 1,
                monotonic_ms: sample.monotonic as u64,
                quality: if good {
                    MeasurementQuality::Good
                } else {
                    MeasurementQuality::ReadError
                },
                utc_epoch: (sample.utc != 0).then_some(sample.utc),
                temperature_c: good.then_some(f64::from(sample.temperature) / 10.0),
                humidity_percent: good.then_some(f64::from(sample.humidity) / 10.0),
            })
        })
        .collect::<Option<_>>()?;
    Some(TelemetryBatch { records })
}

pub fn acknowledge(ids: &[&str]) -> bool {
    if !(1..=BATCH).contains(&ids.len()) {
        return false;
    }
    let Some(mut access) = Access::take(100) else {
        return false;
    };
    let queue = access.queue();
    let mut slots = [None; BATCH];
    for (index, &id) in ids.iter().enumerate() {
        let slot = queue.acknowledged_slot(|record| {
            record_id(&record.id).is_some_and(|record| record.eq_ignore_ascii_case(id))
        });
        if slot.is_none() || slots[..index].contains(&slot) {
            return false;
        }
        slots[index] = slot;
    }
    for slot in slots.into_iter().flatten() {
        if unsafe { spool_erase_slot(slot as u32) } {
            queue.erased(slot);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{
        acknowledge, load_slot, offer, recover, write_pending, Access, Record, Sample, Slot,
        SpoolQueue, RECORD_BYTES,
    };
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::cell::RefCell;

    static LOCKED: AtomicBool = AtomicBool::new(false);
    static ERASE_OK: AtomicBool = AtomicBool::new(false);

    #[derive(Default)]
    struct Flash {
        records: [Option<[u8; RECORD_BYTES]>; 3],
        unreadable: bool,
        write_error: bool,
        writes: Vec<(u32, [u8; RECORD_BYTES])>,
    }

    thread_local! {
        static FLASH: RefCell<Flash> = RefCell::new(Flash::default());
    }

    #[no_mangle]
    extern "C" fn spool_read_slot(slot: u32, record: &mut [u8; RECORD_BYTES], size: usize) -> i32 {
        assert_eq!(size, RECORD_BYTES);
        FLASH.with_borrow(|flash| {
            if slot == 0 && flash.unreadable {
                return -1;
            }
            match flash.records[slot as usize] {
                Some(bytes) => {
                    *record = bytes;
                    1
                }
                None => 0,
            }
        })
    }

    #[no_mangle]
    extern "C" fn spool_write_slot(slot: u32, record: &[u8; RECORD_BYTES], size: usize) -> bool {
        assert_eq!(size, RECORD_BYTES);
        FLASH.with_borrow_mut(|flash| {
            flash.writes.push((slot, *record));
            // The write may already exist despite a failed commit.
            flash.records[slot as usize] = Some(*record);
            !flash.write_error
        })
    }

    #[no_mangle]
    extern "C" fn spool_lock(_: u32) -> bool {
        !LOCKED.swap(true, Ordering::Relaxed)
    }

    #[no_mangle]
    extern "C" fn spool_unlock() {
        assert!(LOCKED.swap(false, Ordering::Relaxed));
    }

    #[no_mangle]
    extern "C" fn spool_erase_slot(slot: u32) -> bool {
        assert_eq!(slot, 0);
        assert!(LOCKED.load(Ordering::Relaxed));
        ERASE_OK.load(Ordering::Relaxed)
    }

    fn fixture(id: [u8; 37]) -> Record {
        Record {
            id,
            boot: *b"b56c6e4e-b0b6-479f-8d27-07aafe94a92f\0",
            sample: Sample {
                monotonic: 10,
                utc: 0,
                temperature: -23,
                humidity: 570,
                quality: 0,
            },
        }
    }

    #[test]
    fn ack_releases_the_slot_only_after_nv_commit() {
        let id = "148f6c34-81a3-4763-a57d-f90af42e0da0";
        let record = fixture(*b"148f6c34-81a3-4763-a57d-f90af42e0da0\0");
        {
            let mut access = Access::take(0).unwrap();
            access.queue().set(0, Slot::Ready(record));
        }
        assert_eq!(offer().unwrap().records[0].record_id, id);
        assert!(acknowledge(&[id]));
        assert_eq!(offer().unwrap().records[0].record_id, id);
        ERASE_OK.store(true, Ordering::Relaxed);
        assert!(!acknowledge(&[id, "f9a4bddc-c627-4f82-8316-6809de352fad"]));
        assert!(!acknowledge(&[id, &id.to_ascii_uppercase()]));
        assert_eq!(offer().unwrap().records[0].record_id, id);
        assert!(acknowledge(&[id]));
        assert!(offer().is_none());
    }

    #[test]
    fn recovers_unreadable_slots_and_retries_the_same_record_after_a_failed_write() {
        let previous = fixture(*b"148f6c34-81a3-4763-a57d-f90af42e0da0\0");
        let payload = fixture(*b"a670f2c1-c027-4433-a6f3-05cbe2af55b4\0");
        let mut future = previous.encode();
        future[0] = 2;
        FLASH.with_borrow_mut(|flash| {
            flash.records[0] = Some(previous.encode());
            flash.records[1] = Some(future);
            flash.unreadable = true;
            flash.write_error = true;
        });
        let mut queue = SpoolQueue::new();
        for index in 0..3 {
            queue.set(index, load_slot(index));
        }
        assert_eq!(queue.slot(0), Slot::Unreadable);
        assert_eq!(queue.slot(1), Slot::Unrecognized);
        assert_eq!(queue.capacity(), super::SLOTS - 2);
        let slot = queue.slot_for(0).unwrap();
        assert_eq!(slot, 2);
        queue.set(slot, Slot::Pending(payload));
        write_pending(&mut queue, slot, payload);
        assert_eq!(queue.slot(slot), Slot::Pending(payload));
        assert!(queue.offer().iter().all(Option::is_none));

        FLASH.with_borrow_mut(|flash| {
            flash.unreadable = false;
            flash.write_error = false;
        });
        let mut cursor = 0;
        recover(&mut queue, &mut cursor);
        assert_eq!(queue.capacity(), super::SLOTS - 1);
        assert_eq!(queue.offer(), [Some(previous), Some(payload), None, None]);
        FLASH.with_borrow(|flash| {
            assert_eq!(flash.records[1], Some(future));
            assert_eq!(flash.writes, [(2, payload.encode()), (2, payload.encode())]);
        });
        assert_eq!(load_slot(2), Slot::Ready(payload));
    }

    #[test]
    fn promotion_waits_for_nvs_commit_and_reuses_an_already_staged_record() {
        let record = fixture(*b"a670f2c1-c027-4433-a6f3-05cbe2af55b4\0");
        let mut queue = SpoolQueue::new();
        FLASH.with_borrow_mut(|flash| flash.write_error = true);

        assert_eq!(
            super::stage(&mut queue, record, true),
            super::Staged::Pending
        );
        assert_eq!(
            super::stage(&mut queue, record, true),
            super::Staged::Pending
        );
        assert!(queue.offer().iter().all(Option::is_none));
        FLASH.with_borrow_mut(|flash| {
            assert_eq!(flash.writes.len(), 1);
            flash.write_error = false;
        });
        let mut cursor = 0;
        recover(&mut queue, &mut cursor);
        assert_eq!(
            super::stage(&mut queue, record, true),
            super::Staged::Stored
        );
        assert_eq!(queue.occupied(), 1);
        assert_eq!(queue.offer(), [Some(record), None, None, None]);
        FLASH.with_borrow(|flash| assert_eq!(flash.writes.len(), 2));
    }

    #[test]
    fn decodes_and_rewrites_the_original_c_layout() {
        let mut previous = [0; RECORD_BYTES];
        previous[..4].copy_from_slice(&1_u32.to_le_bytes());
        previous[4..41].copy_from_slice(b"148f6c34-81a3-4763-a57d-f90af42e0da0\0");
        previous[41..78].copy_from_slice(b"b56c6e4e-b0b6-479f-8d27-07aafe94a92f\0");
        previous[78..80].copy_from_slice(&[0xff, 0xfa]);
        previous[80..88].copy_from_slice(&314_i64.to_le_bytes());
        previous[88..96].copy_from_slice(&1_800_000_000_i64.to_le_bytes());
        previous[96..98].copy_from_slice(&(-23_i16).to_le_bytes());
        previous[98..100].copy_from_slice(&571_u16.to_le_bytes());
        previous[101..104].copy_from_slice(&[0xff, 0x01, 0xa5]);

        let record = Record::decode(&previous).unwrap();
        assert_eq!(record.sample.temperature, -23);
        assert_eq!(record.sample.humidity, 571);
        assert_eq!(record.sample.utc, 1_800_000_000);
        assert_eq!(Record::decode(&record.encode()), Some(record));
        previous[78..80].fill(0);
        previous[101..104].fill(0);
        assert_eq!(record.encode(), previous);

        previous[100] = 3;
        assert!(Record::decode(&previous).is_none());
    }
}
