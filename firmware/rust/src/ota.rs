use core::ffi::c_char;
use gateway_core::ota::{self, State};

#[no_mangle]
extern "C" fn ognivo_ota_replace(state: u32) -> bool {
    State::from_record(state).is_some_and(State::can_replace)
}

#[no_mangle]
extern "C" fn ognivo_ota_transition(state: u32, next: u32) -> bool {
    match (State::from_record(state), State::from_record(next)) {
        (Some(state), Some(next)) => state.permits(next),
        _ => false,
    }
}

#[no_mangle]
extern "C" fn ognivo_ota_state_name(state: u32) -> *const c_char {
    match State::from_record(state) {
        Some(State::Waiting) => c"awaiting_image",
        Some(State::Receiving) => c"receiving",
        Some(State::Staged) => c"staged",
        Some(State::Rebooting) => c"rebooting",
        Some(State::Succeeded) => c"succeeded",
        Some(State::Failed) => c"failed",
        Some(State::RolledBack) => c"rolled_back",
        _ => c"",
    }
    .as_ptr()
}

#[no_mangle]
extern "C" fn ognivo_ota_boot(state: u32, pending: bool, matching: bool, ready: bool) -> u32 {
    ota::on_boot(
        State::from_record(state).unwrap_or(State::Empty),
        pending,
        matching,
        ready,
    ) as u32
}
