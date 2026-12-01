use crate::uplink::{Path, Uplink};
use alloc::{boxed::Box, ffi::CString, format, string::String};
use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_int, c_void, CStr},
    marker::PhantomData,
    mem::{self, MaybeUninit},
    ptr,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};
use gateway_core::{
    maintenance::Activity,
    ota::{self, BootAction, BootImage, Record, State, RECORD_SIZE},
};
use gateway_protocol::{
    manifest::ImageManifest,
    wss::{
        report::{JobKind, JobReport, JobState},
        uuid,
    },
    MODEL,
};

use crate::{diagnostics::diag_event, manifest, port_access::Maintenance, MAINTENANCE_ACTIVITY};

pub mod http;

#[repr(C)]
#[derive(Clone, Copy)]
struct Slot {
    handle: *const c_void,
    address: u32,
    size: u32,
    label: *const c_char,
}

#[repr(C)]
struct Image {
    epoch: u32,
    model: [u8; 32],
    version: [u8; 32],
}

extern "C" {
    fn ota_initialize_lock() -> bool;
    fn ota_lock(wait_ms: u32) -> bool;
    fn ota_unlock();
    fn ota_report_lock();
    fn ota_report_unlock();
    fn ota_release_pem() -> *const c_char;
    fn ota_next_release_pem() -> *const c_char;
    fn ota_record_read(data: *mut u8, size: usize) -> bool;
    fn ota_record_write(data: *const u8, size: usize) -> bool;
    fn ota_slot(running: bool, out: *mut Slot) -> bool;
    fn ota_image(partition: *const c_void, out: *mut Image) -> bool;
    fn ota_trial_pending() -> bool;
    fn ota_services_ready() -> bool;
    fn ota_digest_new() -> *mut c_void;
    fn ota_digest_drop(context: *mut c_void);
    fn ota_http_open(
        uplink: Uplink,
        url: *const c_char,
        auth: *const c_char,
        len: &mut i64,
    ) -> *mut c_void;
    fn ota_schedule_restart();
    fn ota_spawn_download(download: *mut c_void) -> bool;
    fn ota_finish_task();
    fn esp_timer_get_time() -> i64;
    fn esp_ota_begin(partition: *const c_void, size: usize, handle: &mut u32) -> c_int;
    fn esp_ota_write(handle: u32, data: *const u8, len: usize) -> c_int;
    fn esp_ota_end(handle: u32) -> c_int;
    fn esp_ota_abort(handle: u32) -> c_int;
    fn esp_ota_set_boot_partition(partition: *const c_void) -> c_int;
    fn esp_ota_mark_app_valid_cancel_rollback() -> c_int;
    fn esp_ota_mark_app_invalid_rollback_and_reboot() -> c_int;
    fn esp_partition_read(
        partition: *const c_void,
        offset: usize,
        data: *mut c_void,
        size: usize,
    ) -> c_int;
    fn esp_restart() -> !;
    fn esp_http_client_read(client: *mut c_void, data: *mut u8, len: c_int) -> c_int;
    fn esp_http_client_close(client: *mut c_void) -> c_int;
    fn esp_http_client_cleanup(client: *mut c_void) -> c_int;
    fn mbedtls_sha256(data: *const u8, len: usize, out: *mut u8, sha224: c_int) -> c_int;
    fn mbedtls_sha256_update(context: *mut c_void, data: *const u8, len: usize) -> c_int;
    fn mbedtls_sha256_finish(context: *mut c_void, out: *mut u8) -> c_int;

}

struct Published(UnsafeCell<Option<Record>>);
// The SDK spinlock protects the short copy of the OTA record.
unsafe impl Sync for Published {}
static JOB: Published = Published(UnsafeCell::new(None));
static PROGRESS: AtomicU32 = AtomicU32::new(0);
static BOOT_CHECKED: AtomicBool = AtomicBool::new(false);
static RUNNING_IMAGE_VERIFIED: AtomicBool = AtomicBool::new(false);

fn current() -> Option<Record> {
    unsafe {
        ota_report_lock();
        let record = *JOB.0.get();
        ota_report_unlock();
        record
    }
}

fn publish(record: Option<Record>) {
    unsafe {
        ota_report_lock();
        *JOB.0.get() = record;
        ota_report_unlock();
    }
}

fn slot(running: bool) -> Option<Slot> {
    let mut info = MaybeUninit::uninit();
    unsafe { ota_slot(running, info.as_mut_ptr()).then(|| info.assume_init()) }
}

fn image(partition: *const c_void) -> Option<Image> {
    let mut info = MaybeUninit::uninit();
    unsafe { ota_image(partition, info.as_mut_ptr()).then(|| info.assume_init()) }
}

impl Image {
    fn matches(&self, manifest: ImageManifest) -> bool {
        CStr::from_bytes_until_nul(&self.model)
            .is_ok_and(|name| name.to_bytes() == MODEL.as_bytes())
            && CStr::from_bytes_until_nul(&self.version).ok()
                == CStr::from_bytes_until_nul(&manifest.version).ok()
            && manifest.version.contains(&0)
            && self.epoch == manifest.epoch
    }
}

struct Writer {
    job: Option<Record>,
    // The SDK mutex must be released by the task that acquired it.
    _task: PhantomData<*mut ()>,
}

impl Writer {
    fn acquire(wait_ms: u32) -> Option<Self> {
        unsafe { ota_lock(wait_ms) }.then(|| Self {
            job: current(),
            _task: PhantomData,
        })
    }

    fn commit(&mut self, record: Record) -> bool {
        let bytes = record.encode();
        if !unsafe { ota_record_write(bytes.as_ptr(), bytes.len()) } {
            return false;
        }
        self.job = Some(record);
        publish(self.job);
        true
    }

    fn transition(&mut self, state: State, reason: &str) -> bool {
        self.job
            .and_then(|record| record.transition(state, reason))
            .is_some_and(|next| self.commit(next))
    }

    fn prepare(&mut self, id: &str, jws: &str, release: Option<&str>) -> Result<Record, c_int> {
        let target = slot(false).ok_or(422)?;
        let running = image(ptr::null()).ok_or(422)?;
        let pem = unsafe { CStr::from_ptr(ota_release_pem()) };
        let next = unsafe { CStr::from_ptr(ota_next_release_pem()) };
        let verified =
            manifest::verify(jws, pem, (!next.is_empty()).then_some(next), release).ok_or(422)?;
        if verified.size > target.size || verified.epoch < running.epoch {
            return Err(422);
        }
        let mut hash = [0; 32];
        if unsafe { mbedtls_sha256(jws.as_ptr(), jws.len(), hash.as_mut_ptr(), 0) } != 0 {
            return Err(422);
        }
        if let Some(record) = self.job {
            if record.id() == id {
                return (record.manifest_hash == hash).then_some(record).ok_or(409);
            }
            if !record.state.can_replace() {
                return Err(409);
            }
        }
        let record = Record::new(id, hash, verified, target.address).ok_or(422)?;
        self.commit(record).then_some(record).ok_or(503)
    }

    fn for_job(&self, id: &str) -> Result<Record, c_int> {
        self.job.filter(|record| record.id() == id).ok_or(404)
    }

    fn stage(
        &mut self,
        record: Record,
        size: usize,
        read: impl FnMut(&mut [u8]) -> c_int,
    ) -> Result<Record, c_int> {
        let target = slot(false)
            .filter(|slot| slot.address == record.offset)
            .ok_or(422)?;
        if size != record.manifest.size as usize {
            return Err(422);
        }
        let replay = match record.state {
            State::Waiting => false,
            State::Staged => true,
            _ => return Err(409),
        };
        let Some(_maintenance) = Maintenance::acquire(200) else {
            return Err(409);
        };
        PROGRESS.store(0, Ordering::Relaxed);
        if !replay && !self.transition(State::Receiving, "") {
            return Err(503);
        }

        let verified = verify_stream(target, &record, replay, read).is_some();
        let persisted = replay
            || if verified {
                self.transition(State::Staged, "")
            } else {
                self.transition(State::Waiting, "image_rejected")
            };
        diag_event(7, verified && persisted);
        if !persisted {
            return Err(503);
        }
        if !verified {
            return Err(422);
        }
        self.job.ok_or(503)
    }

    fn activate(&mut self, record: Record) -> Result<Record, c_int> {
        if matches!(record.state, State::Rebooting | State::Succeeded) {
            return Ok(record);
        }
        let target = slot(false)
            .filter(|slot| slot.address == record.offset && record.state == State::Staged)
            .ok_or(409)?;
        if !self.transition(State::Rebooting, "") {
            return Err(503);
        }
        if unsafe { esp_ota_set_boot_partition(target.handle) } != 0 {
            self.transition(State::Failed, "boot_selection");
            return Err(422);
        }
        crate::diagnostics::flush_before_reboot();
        unsafe { ota_schedule_restart() };
        self.job.ok_or(503)
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        unsafe { ota_unlock() };
    }
}

struct FlashWriter(u32);

impl FlashWriter {
    fn begin(target: Slot, size: usize) -> Option<Self> {
        let mut handle = 0;
        (unsafe { esp_ota_begin(target.handle, size, &mut handle) } == 0).then(|| Self(handle))
    }

    fn finish(self) -> bool {
        let handle = self.0;
        mem::forget(self); // ESP-IDF consumes the handle even if validation fails.
        unsafe { esp_ota_end(handle) == 0 }
    }
}

impl Drop for FlashWriter {
    fn drop(&mut self) {
        unsafe { esp_ota_abort(self.0) };
    }
}

struct Digest(*mut c_void);

impl Digest {
    fn new() -> Option<Self> {
        let context = unsafe { ota_digest_new() };
        (!context.is_null()).then(|| Self(context))
    }
}

impl Digest {
    fn update(&self, bytes: &[u8]) -> bool {
        unsafe { mbedtls_sha256_update(self.0, bytes.as_ptr(), bytes.len()) == 0 }
    }

    fn matches(&self, expected: &[u8; 32]) -> bool {
        let mut hash = [0; 32];
        (unsafe { mbedtls_sha256_finish(self.0, hash.as_mut_ptr()) == 0 }) && &hash == expected
    }
}

impl Drop for Digest {
    fn drop(&mut self) {
        unsafe { ota_digest_drop(self.0) };
    }
}

fn verify_stream(
    target: Slot,
    record: &Record,
    replay: bool,
    mut read: impl FnMut(&mut [u8]) -> c_int,
) -> Option<()> {
    let size = record.manifest.size as usize;
    let mut bytes = [0; 2048];
    let mut done = 0;
    let deadline = now().saturating_add(180_000_000);
    let digest = Digest::new()?;
    let writer = if replay {
        None
    } else {
        Some(FlashWriter::begin(target, size)?)
    };

    while done < size {
        if now() >= deadline {
            return None;
        }
        let pending = (size - done).min(bytes.len());
        let count = usize::try_from(read(&mut bytes[..pending])).ok()?;
        if count == 0 || count > pending || now() >= deadline {
            return None;
        }
        if writer
            .as_ref()
            .is_some_and(|writer| unsafe { esp_ota_write(writer.0, bytes.as_ptr(), count) } != 0)
            || !digest.update(&bytes[..count])
        {
            return None;
        }
        done += count;
        PROGRESS.store((100 * done / size) as u32, Ordering::Relaxed);
    }

    if !digest.matches(&record.manifest.sha) || writer.is_some_and(|writer| !writer.finish()) {
        return None;
    }
    image(target.handle)?.matches(record.manifest).then_some(())
}

struct Download {
    id: String,
    url: CString,
    auth: CString,
    path: Path,
    _activity: Activity<'static>,
}

pub fn download(
    id: &str,
    jws: &str,
    release: &str,
    token: &str,
    port: u16,
    source: (&CStr, Path),
) -> Option<JobReport> {
    let (host, path) = source;
    if !BOOT_CHECKED.load(Ordering::Acquire)
        || release.is_empty()
        || release.len() > 128
        || matches!(release, "." | "..")
        || !release
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b"._-".contains(&ch))
        || !uuid(token)
        || port == 0
    {
        return None;
    }
    let host = host.to_str().ok()?;
    let url = CString::new(format!(
        "https://{host}:{port}/device/v1/releases/{release}/image"
    ))
    .ok()?;
    let auth = CString::new(format!("Bearer {token}")).ok()?;
    let mut writer = Writer::acquire(0)?;
    let activity = MAINTENANCE_ACTIVITY.acquire()?;
    let record = writer.prepare(id, jws, Some(release)).ok()?;
    if record.state == State::Waiting {
        let download = Box::new(Download {
            id: id.into(),
            url,
            auth,
            path,
            _activity: activity,
        });
        let task = Box::into_raw(download);
        if !unsafe { ota_spawn_download(task.cast()) } {
            drop(unsafe { Box::from_raw(task) });
            return None;
        }
    }
    Some(job_report(record))
}

struct HttpDownload(*mut c_void);

impl Drop for HttpDownload {
    fn drop(&mut self) {
        unsafe {
            esp_http_client_close(self.0);
            esp_http_client_cleanup(self.0);
        }
    }
}

fn download_image(download: &Download) -> Option<()> {
    let mut writer = Writer::acquire(1000)?;
    let record = writer
        .for_job(&download.id)
        .ok()
        .filter(|record| record.state == State::Waiting)?;
    let mut len = -1;
    let result = (|| {
        if !download.path.is_current() {
            return None;
        }
        let client = unsafe {
            ota_http_open(
                download.path.uplink,
                download.url.as_ptr(),
                download.auth.as_ptr(),
                &mut len,
            )
        };
        if client.is_null() {
            return None;
        }
        let client = HttpDownload(client);
        let size = usize::try_from(len).ok()?;
        writer
            .stage(record, size, |data| unsafe {
                esp_http_client_read(client.0, data.as_mut_ptr(), data.len() as c_int)
            })
            .ok()
    })();
    if let Some(staged) = result {
        writer.activate(staged).ok()?;
        Some(())
    } else {
        writer.transition(State::Failed, "release_download");
        None
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_ota_download_task(data: *mut Download) {
    let download = unsafe { Box::from_raw(data) };
    download_image(&download);
    drop(download);
    unsafe { ota_finish_task() };
}

pub fn initialize() {
    let record = if unsafe { ota_initialize_lock() } {
        let mut bytes = [0; RECORD_SIZE];
        if unsafe { ota_record_read(bytes.as_mut_ptr(), bytes.len()) } {
            Record::decode(&bytes)
        } else {
            None
        }
    } else {
        None
    };
    publish(record);
}

#[cfg(feature = "bench-ota-hold")]
fn hold_trial_for_power_cut() -> ! {
    extern "C" {
        fn esp_rom_printf(format: *const c_char, ...) -> c_int;
    }

    unsafe {
        esp_rom_printf(c"OGNIVO BENCH OTA: PENDING_VERIFY, ready for power cut\n".as_ptr());
    }
    loop {
        crate::serial_io::delay(1000);
    }
}

fn read_image_chunks(
    size: usize,
    mut read: impl FnMut(usize, &mut [u8]) -> bool,
    mut digest: impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut buffer = [0; 2048];
    for offset in (0..size).step_by(buffer.len()) {
        let length = (size - offset).min(buffer.len());
        let chunk = &mut buffer[..length];
        if !read(offset, chunk) || !digest(chunk) {
            return false;
        }
    }
    true
}

fn running_image(record: Record) -> BootImage {
    let Some(running) = slot(true) else {
        return BootImage::Unverified;
    };
    if running.address != record.offset {
        return BootImage::PreviousSlot;
    }
    if record.manifest.size > running.size
        || !image(running.handle).is_some_and(|description| description.matches(record.manifest))
    {
        return BootImage::Unverified;
    }
    let Some(digest) = Digest::new() else {
        return BootImage::Unverified;
    };
    // The signed manifest covers the file bytes, including its exact final length.
    // esp_partition_read also handles encrypted app partitions.
    let complete = read_image_chunks(
        record.manifest.size as usize,
        |offset, bytes| {
            if offset != 0 && offset.is_multiple_of(64 * 1024) {
                crate::serial_io::delay(1);
            }
            unsafe {
                esp_partition_read(
                    running.handle,
                    offset,
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                ) == 0
            }
        },
        |bytes| digest.update(bytes),
    );
    if complete && digest.matches(&record.manifest.sha) {
        BootImage::Verified
    } else {
        BootImage::Unverified
    }
}

pub fn boot_health(local_management_ready: bool) {
    let record = current();
    let pending = unsafe { ota_trial_pending() };
    #[cfg(feature = "bench-ota-hold")]
    if pending {
        hold_trial_for_power_cut();
    }
    let running = record
        .filter(|record| matches!(record.state, State::Rebooting | State::Succeeded))
        .map(running_image)
        .unwrap_or(BootImage::Unverified);
    RUNNING_IMAGE_VERIFIED.store(running == BootImage::Verified, Ordering::Release);
    let ready = local_management_ready && unsafe { ota_services_ready() };
    let state = record.map_or(State::Empty, |record| record.state);
    let action = ota::on_boot(state, pending, running, ready);
    if action == BootAction::RejectTrial {
        diag_event(
            gateway_protocol::wss::report::DIAG_OTA_HEALTH_REJECTED.into(),
            false,
        );
        crate::diagnostics::flush_before_reboot();
        unsafe {
            esp_ota_mark_app_invalid_rollback_and_reboot();
            esp_restart();
        }
    }

    let Some(mut writer) = Writer::acquire(0) else {
        if pending {
            unsafe { esp_restart() };
        }
        return;
    };
    match action {
        BootAction::ConfirmTrial => {
            if unsafe { esp_ota_mark_app_valid_cancel_rollback() } != 0 {
                unsafe { esp_restart() };
            }
            writer.transition(State::Succeeded, "");
        }
        BootAction::RecordSuccess => {
            writer.transition(State::Succeeded, "");
        }
        BootAction::RecordRollback => {
            writer.transition(State::RolledBack, "previous_slot");
            diag_event(
                gateway_protocol::wss::report::DIAG_OTA_ROLLBACK.into(),
                false,
            );
        }
        BootAction::RecordVerificationFailure => {
            writer.transition(State::Failed, "image_verification");
            diag_event(
                gateway_protocol::wss::report::DIAG_OTA_HEALTH_REJECTED.into(),
                false,
            );
        }
        BootAction::RetryUpload => {
            writer.transition(State::Waiting, "interrupted_upload");
        }
        _ => (),
    }
    drop(writer);
    BOOT_CHECKED.store(true, Ordering::Release);
}

fn report_state(state: State) -> JobState {
    match state {
        State::Empty | State::Failed => JobState::Failed,
        State::Waiting => JobState::AwaitingImage,
        State::Receiving => JobState::Receiving,
        State::Staged => JobState::Staged,
        State::Rebooting => JobState::Rebooting,
        State::Succeeded => JobState::Succeeded,
        State::RolledBack => JobState::RolledBack,
    }
}

pub fn diagnostic_state() -> Option<JobState> {
    current().map(|record| report_state(record.state))
}

fn job_report(record: Record) -> JobReport {
    let state = report_state(record.state);
    let mut report = JobReport::new(record.id().into(), state);
    report.kind = Some(JobKind::FirmwareUpdate);
    report.reason = (!record.reason().is_empty()).then(|| record.reason().into());
    report.active_slot = slot(true).map(|slot| {
        unsafe { CStr::from_ptr(slot.label) }
            .to_string_lossy()
            .into_owned()
    });
    report.progress_percent = match state {
        JobState::Receiving => Some(PROGRESS.load(Ordering::Relaxed)),
        JobState::Succeeded | JobState::Staged => Some(100),
        _ => None,
    };
    if state == JobState::Succeeded {
        if RUNNING_IMAGE_VERIFIED.load(Ordering::Acquire) {
            let mut hex = [0; 64];
            crate::identity::write_hex(&record.manifest.sha, &mut hex);
            report.applied_sha256 = core::str::from_utf8(&hex).ok().map(String::from);
        }
        report.applied_version = image(ptr::null()).and_then(|image| {
            CStr::from_bytes_until_nul(&image.version)
                .ok()
                .map(|version| version.to_string_lossy().into_owned())
        });
    }
    report
}

pub fn activation_pending() -> bool {
    current().is_some_and(|record| record.state == State::Rebooting)
}

pub fn report() -> Option<JobReport> {
    current().map(job_report)
}

fn now() -> i64 {
    unsafe { esp_timer_get_time() }
}

#[cfg(test)]
mod tests {
    use super::read_image_chunks;
    use alloc::vec::Vec;

    #[test]
    fn partition_readback_covers_exact_image_length_and_stops_on_flash_error() {
        let partition: Vec<u8> = (0..8192).map(|offset| (offset % 251) as u8).collect();
        let image_size = 4101;
        let mut offsets = Vec::new();
        let mut signed_bytes = Vec::new();
        assert!(read_image_chunks(
            image_size,
            |offset, bytes| {
                offsets.push((offset, bytes.len()));
                bytes.copy_from_slice(&partition[offset..offset + bytes.len()]);
                true
            },
            |bytes| {
                signed_bytes.extend_from_slice(bytes);
                true
            },
        ));
        assert_eq!(offsets, [(0, 2048), (2048, 2048), (4096, 5)]);
        assert_eq!(signed_bytes, partition[..image_size]);

        let mut chunks = 0;
        assert!(!read_image_chunks(
            image_size,
            |offset, _| offset == 0,
            |_| {
                chunks += 1;
                true
            },
        ));
        assert_eq!(chunks, 1);
    }
}
