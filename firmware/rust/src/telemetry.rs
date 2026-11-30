use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_int, CStr},
};
use gateway_core::telemetry::Queue;
use gateway_protocol::wss::uuid;

const SLOTS: usize = 96;
const BATCH: usize = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Sample {
    monotonic: i64,
    utc: i64,
    temperature: i16,
    humidity: u16,
    quality: i8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Record {
    schema: u32,
    id: [u8; 37],
    boot: [u8; 37],
    value: Sample,
}

const _: () = assert!(core::mem::size_of::<Record>() == 104);
type SpoolQueue = Queue<Record, SLOTS, BATCH>;
struct Spool(UnsafeCell<SpoolQueue>);

// Все вызовы из C проходят под одним mutex. На этапе загрузки работает только app_main.
unsafe impl Sync for Spool {}
static SPOOL: Spool = Spool(UnsafeCell::new(Queue::new()));

fn record_id(bytes: &[u8; 37]) -> Option<&str> {
    (bytes[36] == 0)
        .then(|| core::str::from_utf8(&bytes[..36]).ok())
        .flatten()
        .filter(|id| uuid(id))
}

#[no_mangle]
unsafe extern "C" fn ognivo_spool_store(slot: usize, record: &Record) -> bool {
    if slot >= SLOTS
        || record.schema != 1
        || record_id(&record.id).is_none()
        || record_id(&record.boot).is_none()
        || record.value.monotonic < 0
        || record.value.utc < 0
        || !matches!(record.value.quality, 0 | 1)
        || record.value.humidity > 1000
        || !(-400..=1250).contains(&record.value.temperature)
    {
        return false;
    }
    (*SPOOL.0.get()).store(slot, *record);
    true
}

#[no_mangle]
unsafe extern "C" fn ognivo_spool_slot(urgent: bool) -> c_int {
    (*SPOOL.0.get())
        .slot_for(if urgent { 0 } else { 8 })
        .map_or(-1, |s| s as c_int)
}

#[no_mangle]
unsafe extern "C" fn ognivo_spool_offer(out: *mut Record, max: usize) -> usize {
    let mut n = 0;
    for value in (*SPOOL.0.get()).offer().into_iter().flatten().take(max) {
        out.add(n).write(value);
        n += 1;
    }
    n
}

#[no_mangle]
unsafe extern "C" fn ognivo_spool_ack_slot(id: *const c_char) -> c_int {
    let Ok(id) = CStr::from_ptr(id).to_str() else {
        return -1;
    };
    (*SPOOL.0.get())
        .acknowledged_slot(|record| record_id(&record.id) == Some(id))
        .map_or(-1, |s| s as c_int)
}

#[no_mangle]
unsafe extern "C" fn ognivo_spool_erased(slot: usize) {
    (*SPOOL.0.get()).erased(slot);
}
