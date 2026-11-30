use core::ffi::c_int;
use gateway_core::command_journal::{Error, Store};

extern "C" {
    fn command_store_open(handle: &mut u32) -> bool;
    fn command_store_close(handle: u32);
    fn command_store_read(handle: u32, slot: u32, output: *mut u8, size: usize) -> c_int;
    fn command_store_write(handle: u32, slot: u32, data: *const u8, length: usize) -> bool;
}

pub struct CommandStore(u32);

impl CommandStore {
    pub fn open() -> Result<Self, Error> {
        let mut handle = 0;
        if !unsafe { command_store_open(&mut handle) } {
            return Err(Error::Storage);
        }
        Ok(Self(handle))
    }
}

impl Store for CommandStore {
    fn read(&mut self, slot: usize, out: &mut [u8]) -> Result<Option<usize>, Error> {
        let size = unsafe { command_store_read(self.0, slot as u32, out.as_mut_ptr(), out.len()) };
        match size {
            0 => Ok(None),
            1.. => Ok(Some(size as usize)),
            _ => Err(Error::Storage),
        }
    }

    fn write(&mut self, slot: usize, record: &[u8]) -> Result<(), Error> {
        if !unsafe { command_store_write(self.0, slot as u32, record.as_ptr(), record.len()) } {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

impl Drop for CommandStore {
    fn drop(&mut self) {
        unsafe { command_store_close(self.0) };
    }
}
