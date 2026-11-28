use std::ffi::c_void;

#[derive(Debug, PartialEq, Eq)]
pub enum MapError {
    Rejected,
}

pub struct Mapped {
    ptr: *mut u8,
    len: usize,
}

impl Mapped {
    pub fn len(&self) -> usize {
        self.len
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        release(self.ptr, self.len);
    }
}

pub fn map_image(bytes: &[u8]) -> Result<Mapped, MapError> {
    if bytes.len() < 64 {
        return Err(MapError::Rejected);
    }
    allocate(bytes)
}

pub fn strip_mark(bytes: &[u8]) -> &[u8] {
    let marker = b"\nSERAPHIM-MARK:";
    bytes
        .windows(marker.len())
        .position(|window| window == marker)
        .map(|index| &bytes[..index])
        .unwrap_or(bytes)
}

#[cfg(target_os = "windows")]
fn allocate(bytes: &[u8]) -> Result<Mapped, MapError> {
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const PAGE_READWRITE: u32 = 0x04;
    extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
    }
    let ptr = unsafe { VirtualAlloc(std::ptr::null_mut(), bytes.len(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    if ptr.is_null() {
        return Err(MapError::Rejected);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
    }
    Ok(Mapped { ptr: ptr as *mut u8, len: bytes.len() })
}

#[cfg(target_os = "windows")]
fn release(ptr: *mut u8, _len: usize) {
    const MEM_RELEASE: u32 = 0x8000;
    extern "system" {
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
    }
    if !ptr.is_null() {
        unsafe {
            VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
        }
    }
}

#[cfg(target_os = "linux")]
fn allocate(bytes: &[u8]) -> Result<Mapped, MapError> {
    let name = std::ffi::CString::new("seraphim").map_err(|_| MapError::Rejected)?;
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(MapError::Rejected);
    }
    let written = unsafe { libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len()) };
    if written != bytes.len() as isize {
        unsafe { libc::close(fd); }
        return Err(MapError::Rejected);
    }
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bytes.len(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
            fd,
            0,
        )
    };
    unsafe { libc::close(fd); }
    if ptr == libc::MAP_FAILED {
        return Err(MapError::Rejected);
    }
    Ok(Mapped { ptr: ptr as *mut u8, len: bytes.len() })
}

#[cfg(target_os = "linux")]
fn release(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            libc::munmap(ptr as *mut libc::c_void, len);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn allocate(_bytes: &[u8]) -> Result<Mapped, MapError> {
    Err(MapError::Rejected)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn release(_ptr: *mut u8, _len: usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_map_creates_no_file() {
        let dir = std::env::temp_dir().join(format!("seraphim-map-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let original = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let rejected = map_image(&[]);
        let mapped = map_image(&[7u8; 64]);
        let entries = std::fs::read_dir(&dir).unwrap().count();
        std::env::set_current_dir(&original).unwrap();
        assert!(rejected.is_err());
        assert!(mapped.is_ok());
        assert_eq!(entries, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watermark_trailer_is_removed() {
        let plain = b"plugin-bytes\nSERAPHIM-MARK:abc";
        assert_eq!(strip_mark(plain), b"plugin-bytes");
    }
}
