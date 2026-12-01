use core::cell::UnsafeCell;
use gateway_core::{
    connection::MAX_RAW_FRAME,
    mirror::{Cursor, Frames, Gap},
};

extern "C" {
    fn ports_mirror_lock();
    fn ports_mirror_unlock();
}

#[derive(Default)]
struct State {
    generation: u32,
    subscribers: usize,
    frames: Option<Frames>,
}

#[derive(Default)]
pub struct Feed(UnsafeCell<State>);

// Calls on a feed are serialized by the ESP-IDF mirror spinlock.
unsafe impl Sync for Feed {}

impl Feed {
    fn access<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        unsafe {
            ports_mirror_lock();
            let result = f(&mut *self.0.get());
            ports_mirror_unlock();
            result
        }
    }

    pub fn source(&self) -> Source<'_> {
        Source(self)
    }

    pub fn subscribe(&self) -> Option<Tap<'_>> {
        let attach = |state: &mut State| {
            let frames = state.frames.as_ref()?;
            state.subscribers += 1;
            Some(Tap {
                feed: self,
                cursor: frames.cursor(state.generation),
            })
        };
        if let Some(tap) = self.access(attach) {
            return Some(tap);
        }

        // Allocate and drop heap buffers after releasing the critical section.
        let mut allocated = Some(Frames::allocate()?);
        self.access(|state| {
            if state.frames.is_none() {
                state.frames = allocated.take();
            }
            attach(state)
        })
    }
}

pub struct Source<'a>(&'a Feed);

impl Source<'_> {
    pub fn publish(&self, bytes: &[u8]) {
        self.0.access(|state| {
            if let Some(frames) = &mut state.frames {
                frames.publish(state.generation, bytes);
            }
        });
    }
}

impl Drop for Source<'_> {
    fn drop(&mut self) {
        self.0.access(|state| {
            state.generation = state.generation.wrapping_add(1);
        });
    }
}

pub struct Tap<'a> {
    feed: &'a Feed,
    cursor: Cursor,
}

impl Tap<'_> {
    pub fn copy_next(&mut self, out: &mut [u8; MAX_RAW_FRAME]) -> Result<Option<usize>, Gap> {
        self.feed.access(|state| {
            state.frames.as_ref().ok_or(Gap::Ended)?.copy_next(
                state.generation,
                &mut self.cursor,
                out,
            )
        })
    }
}

impl Drop for Tap<'_> {
    fn drop(&mut self) {
        let unused = self.feed.access(|state| {
            state.subscribers -= 1;
            if state.subscribers == 0 {
                state.frames.take()
            } else {
                None
            }
        });
        drop(unused);
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    static LOCKED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    extern "C" fn ports_mirror_lock() {
        while LOCKED.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }

    #[no_mangle]
    extern "C" fn ports_mirror_unlock() {
        LOCKED.store(false, Ordering::Release);
    }
}
