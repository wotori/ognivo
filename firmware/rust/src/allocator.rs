use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
extern "C" {
    fn heap_caps_aligned_alloc(align: usize, size: usize, caps: u32) -> *mut c_void;
    fn heap_caps_free(p: *mut c_void);
}
struct EspHeap;
unsafe impl GlobalAlloc for EspHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        const MALLOC_CAP_8BIT: u32 = 1 << 2;
        heap_caps_aligned_alloc(layout.align().max(4), layout.size().max(1), MALLOC_CAP_8BIT).cast()
    }
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) {
        heap_caps_free(p.cast())
    }
}
#[global_allocator]
static HEAP: EspHeap = EspHeap;
