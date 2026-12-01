use crate::identity;
use core::{
    cell::UnsafeCell,
    ffi::{c_int, c_void},
    marker::PhantomData,
    sync::atomic::{AtomicU32, Ordering},
};
use gateway_core::telemetry::Queue;
use gateway_protocol::wss::{
    report::{Measurement, MeasurementQuality, TelemetryBatch},
    uuid,
};

const SLOTS: usize = 96;
const BATCH: usize = 4;
const RESERVED_ERRORS: usize = 8;
const SAMPLE_BYTES: usize = 21;
const RECORD_BYTES: usize = 104;

extern "C" {
    fn esp_timer_get_time() -> i64;
    fn spool_open(capacity: u32, sample_size: usize) -> bool;
    fn spool_spawn(writer: extern "C" fn(*mut c_void));
    fn spool_push_sample(sample: &[u8; SAMPLE_BYTES]) -> bool;
    fn spool_wait_sample(sample: &mut [u8; SAMPLE_BYTES]) -> bool;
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

pub fn queue_usage() -> (u16, Option<u16>) {
    (
        SLOTS as u16,
        Access::take(0).map(|mut access| access.queue().occupied() as u16),
    )
}

#[no_mangle]
extern "C" fn spool_dropped() -> u32 {
    DROPPED.load(Ordering::Relaxed)
}

pub fn start() {
    if !unsafe { spool_open(8, SAMPLE_BYTES) } {
        return;
    }
    let Some(mut access) = Access::take(u32::MAX) else {
        return;
    };
    let queue = access.queue();
    let mut bytes = [0; RECORD_BYTES];
    for slot in 0..SLOTS {
        let result = unsafe { spool_read_slot(slot as u32, &mut bytes, RECORD_BYTES) };
        match result {
            0 => (),
            1 => match Record::decode(&bytes) {
                Some(record) => queue.store(slot, record),
                None => lose(),
            },
            _ => lose(),
        }
    }
    drop(access);
    unsafe { spool_spawn(writer) };
}

extern "C" fn writer(_: *mut c_void) {
    let mut bytes = [0; SAMPLE_BYTES];
    loop {
        if !unsafe { spool_wait_sample(&mut bytes) } {
            continue;
        }
        let Some(sample) = Sample::decode(&bytes) else {
            lose();
            continue;
        };
        let Some(mut access) = Access::take(u32::MAX) else {
            lose();
            continue;
        };
        let queue = access.queue();
        let reserved = if sample.quality == 0 {
            RESERVED_ERRORS
        } else {
            0
        };
        let Some(slot) = queue.slot_for(reserved) else {
            lose();
            continue;
        };
        let record = Record {
            id: identity::uuid(),
            boot: identity::boot_id(),
            sample,
        };
        let bytes = record.encode();
        if unsafe { spool_write_slot(slot as u32, &bytes, bytes.len()) } {
            queue.store(slot, record);
        } else {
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

pub fn acknowledge(ids: &[&str]) {
    for &id in ids {
        let Some(mut access) = Access::take(100) else {
            continue;
        };
        let queue = access.queue();
        if let Some(slot) = queue.acknowledged_slot(|record| record_id(&record.id) == Some(id)) {
            if unsafe { spool_erase_slot(slot as u32) } {
                queue.erased(slot);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{acknowledge, offer, Access, Record, Sample, RECORD_BYTES};
    use core::sync::atomic::{AtomicBool, Ordering};

    static LOCKED: AtomicBool = AtomicBool::new(false);
    static ERASE_OK: AtomicBool = AtomicBool::new(false);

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

    #[test]
    fn ack_releases_the_slot_only_after_nv_commit() {
        let id = "148f6c34-81a3-4763-a57d-f90af42e0da0";
        let mut record_id = [0; 37];
        record_id[..36].copy_from_slice(id.as_bytes());
        let record = Record {
            id: record_id,
            boot: *b"b56c6e4e-b0b6-479f-8d27-07aafe94a92f\0",
            sample: Sample {
                monotonic: 10,
                utc: 0,
                temperature: -23,
                humidity: 570,
                quality: 0,
            },
        };
        {
            let mut access = Access::take(0).unwrap();
            access.queue().store(0, record);
        }
        assert_eq!(offer().unwrap().records[0].record_id, id);
        acknowledge(&[id]);
        assert_eq!(offer().unwrap().records[0].record_id, id);
        ERASE_OK.store(true, Ordering::Relaxed);
        acknowledge(&[id]);
        assert!(offer().is_none());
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
