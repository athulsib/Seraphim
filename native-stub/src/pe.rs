use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::MapError;

#[derive(Clone, Copy)]
pub struct Host {
    pub env: *mut c_void,
    pub loader: *mut c_void,
    pub define_class: unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, u64, *const u8, u64) -> i32,
    pub install_jar: unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, u64) -> i32,
}

#[repr(C)]
struct Args {
    body: *mut u8,
    body_len: u64,
    token: *const u8,
    token_len: u64,
    endpoint: *const u8,
    endpoint_len: u64,
    pin: *const u8,
    env: *mut c_void,
    loader: *mut c_void,
    net: *mut c_void,
    define_class: unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, u64, *const u8, u64) -> i32,
    install_jar: unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, u64) -> i32,
    send: unsafe extern "C" fn(*mut c_void, *const u8, u64) -> i32,
    recv: unsafe extern "C" fn(*mut c_void, *mut u8, u64) -> i32,
    self_image: *const u8,
    self_len: u64,
}

struct Net {
    stream: TcpStream,
}

struct Section {
    va: u32,
    raw_size: u32,
    raw: u32,
}

struct Import {
    iat: u32,
    slot: u32,
    proc: *mut c_void,
}

struct Image {
    size: u32,
    headers: u32,
    base: u64,
    entry: u32,
    attest: u32,
    sections: Vec<Section>,
    relocs: Vec<(u32, u16)>,
    imports: Vec<Import>,
}

struct Kept {
    bytes: Vec<u8>,
    func: unsafe extern "C" fn(*const u8, u64, *mut u8) -> i32,
}

static KEPT: std::sync::Mutex<Option<Kept>> = std::sync::Mutex::new(None);

pub fn attest_now() -> Option<Vec<u8>> {
    let guard = KEPT.lock().ok()?;
    let kept = guard.as_ref()?;
    let mut hash = [0u8; 32];
    let sample = unsafe { (kept.func)(kept.bytes.as_ptr(), kept.bytes.len() as u64, hash.as_mut_ptr()) };
    if sample < 0 {
        return None;
    }
    let mut out = hash.to_vec();
    out.push(sample as u8);
    Some(out)
}

pub fn call(image: &[u8], token: &[u8], endpoint: &[u8], host: Host) -> Result<i32, MapError> {
    let (prologue, body_off, body_len, pin_off) = header(image)?;
    let parsed = parse_pe(prologue)?;
    let port = loopback_port(endpoint).ok_or(MapError::Rejected)?;
    let stream = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(5))
        .map_err(|_| MapError::Rejected)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_nodelay(true);
    let mut net = Box::new(Net { stream });
    let srph = allocate(image)?;
    let mapped = map_image(prologue, &parsed)?;
    let trampoline = mapped.len - 16;
    unsafe {
        let entry = mapped.ptr.add(parsed.entry as usize);
        let gate = mapped.ptr.add(trampoline);
        *gate = 0x48;
        *gate.add(1) = 0xB8;
        (gate.add(2) as *mut u64).write_unaligned(entry as u64);
        *gate.add(10) = 0xFF;
        *gate.add(11) = 0xE0;
    }
    protect_execute(mapped.ptr, mapped.len)?;
    crate::allow_call(mapped.ptr, mapped.len, trampoline)?;
    let mut args = Args {
        body: unsafe { srph.ptr.add(body_off) },
        body_len: body_len as u64,
        token: token.as_ptr(),
        token_len: token.len() as u64,
        endpoint: endpoint.as_ptr(),
        endpoint_len: endpoint.len() as u64,
        pin: unsafe { srph.ptr.add(pin_off) },
        env: host.env,
        loader: host.loader,
        net: net.as_mut() as *mut Net as *mut c_void,
        define_class: host.define_class,
        install_jar: host.install_jar,
        send: net_send,
        recv: net_recv,
        self_image: prologue.as_ptr(),
        self_len: prologue.len() as u64,
    };
    let code = unsafe {
        let start: unsafe extern "C" fn(*mut Args) -> i32 = std::mem::transmute(mapped.ptr.add(trampoline));
        start(&mut args)
    };
    if code == 0 {
        if let Ok(mut slot) = KEPT.lock() {
            let func = unsafe {
                std::mem::transmute::<_, unsafe extern "C" fn(*const u8, u64, *mut u8) -> i32>(
                    mapped.ptr.add(parsed.attest as usize),
                )
            };
            *slot = Some(Kept { bytes: prologue.to_vec(), func });
            std::mem::forget(mapped);
        }
    }
    drop(net);
    drop(srph);
    Ok(code)
}

fn header(image: &[u8]) -> Result<(&[u8], usize, usize, usize), MapError> {
    if image.len() < 64 || &image[..4] != b"SRPH" || image[4] != 1 || image[5] != 1 {
        return Err(MapError::Rejected);
    }
    let header_len = u16::from_be_bytes([image[6], image[7]]) as usize;
    let prologue_off = u32::from_be_bytes(image[8..12].try_into().unwrap()) as usize;
    let prologue_len = u32::from_be_bytes(image[12..16].try_into().unwrap()) as usize;
    let body_off = u32::from_be_bytes(image[16..20].try_into().unwrap()) as usize;
    let body_len = u32::from_be_bytes(image[20..24].try_into().unwrap()) as usize;
    if header_len < 64
        || prologue_off < header_len
        || prologue_len == 0
        || prologue_len > 64 * 1024
        || prologue_off.saturating_add(prologue_len) > image.len()
        || body_off < prologue_off + prologue_len
        || body_len < 28
        || body_len > 16 * 1024 * 1024 + 28
        || body_off.saturating_add(body_len) > image.len()
    {
        return Err(MapError::Rejected);
    }
    Ok((&image[prologue_off..prologue_off + prologue_len], body_off, body_len, 32))
}

fn parse_pe(file: &[u8]) -> Result<Image, MapError> {
    if file.len() < 0x40 || file[0] != b'M' || file[1] != b'Z' {
        return Err(MapError::Rejected);
    }
    let lfanew = read_u32(file, 0x3c).ok_or(MapError::Rejected)? as usize;
    if lfanew < 64 || lfanew > 1024 || lfanew + 24 > file.len() || read_u32(file, lfanew) != Some(0x4550) {
        return Err(MapError::Rejected);
    }
    if read_u16(file, lfanew + 4) != Some(0x8664) {
        return Err(MapError::Rejected);
    }
    let sections = read_u16(file, lfanew + 6).ok_or(MapError::Rejected)? as usize;
    let optional_size = read_u16(file, lfanew + 20).ok_or(MapError::Rejected)? as usize;
    let optional = lfanew + 24;
    if sections == 0 || sections > 8 || optional_size < 240 || optional + optional_size > file.len() {
        return Err(MapError::Rejected);
    }
    if read_u16(file, optional) != Some(0x20b) {
        return Err(MapError::Rejected);
    }
    let size = read_u32(file, optional + 56).ok_or(MapError::Rejected)?;
    let headers = read_u32(file, optional + 60).ok_or(MapError::Rejected)?;
    let preferred = read_u64(file, optional + 24).ok_or(MapError::Rejected)?;
    if size == 0 || size > 64 * 1024 || headers == 0 || headers as usize > file.len() {
        return Err(MapError::Rejected);
    }
    let tls = dir(file, optional, 9)?;
    let delay = dir(file, optional, 13)?;
    if tls.1 != 0 || delay.1 != 0 {
        return Err(MapError::Rejected);
    }
    let table = optional + optional_size;
    if table + sections * 40 > file.len() {
        return Err(MapError::Rejected);
    }
    let mut layout = Vec::new();
    for index in 0..sections {
        let header = table + index * 40;
        let va = read_u32(file, header + 12).ok_or(MapError::Rejected)?;
        let raw_size = read_u32(file, header + 16).ok_or(MapError::Rejected)?;
        let raw = read_u32(file, header + 20).ok_or(MapError::Rejected)?;
        if raw_size > 0 && (raw as usize).saturating_add(raw_size as usize) > file.len() {
            return Err(MapError::Rejected);
        }
        if va.saturating_add(raw_size) > size {
            return Err(MapError::Rejected);
        }
        layout.push(Section { va, raw_size, raw });
    }
    let export = dir(file, optional, 0)?;
    let entry = export_rva(file, &layout, export.0, export.1, "seraphim_prologue").ok_or(MapError::Rejected)?;
    let attest = export_rva(file, &layout, export.0, export.1, "seraphim_attest").ok_or(MapError::Rejected)?;
    if entry == 0 || entry >= size || attest == 0 || attest >= size {
        return Err(MapError::Rejected);
    }
    let reloc = dir(file, optional, 5)?;
    let relocs = relocations(file, &layout, reloc.0, reloc.1)?;
    let import = dir(file, optional, 1)?;
    let imports = imports(file, &layout, import.0)?;
    Ok(Image { size, headers, base: preferred, entry, attest, sections: layout, relocs, imports })
}

fn dir(file: &[u8], optional: usize, index: usize) -> Result<(u32, u32), MapError> {
    let at = optional + 112 + index * 8;
    if at + 8 > file.len() {
        return Err(MapError::Rejected);
    }
    Ok((read_u32(file, at).unwrap(), read_u32(file, at + 4).unwrap()))
}

fn export_rva(file: &[u8], sections: &[Section], rva: u32, size: u32, wanted: &str) -> Option<u32> {
    let dir = rva_off(file, sections, rva)?;
    if dir + 40 > file.len() {
        return None;
    }
    let functions_count = read_u32(file, dir + 20)? as usize;
    let names = read_u32(file, dir + 24)? as usize;
    if functions_count == 0 || functions_count > 32 || names == 0 || names > 32 {
        return None;
    }
    let name_table = rva_off(file, sections, read_u32(file, dir + 32)?)?;
    let ordinals = rva_off(file, sections, read_u32(file, dir + 36)?)?;
    let functions = rva_off(file, sections, read_u32(file, dir + 28)?)?;
    for index in 0..names {
        let name_rva = read_u32(file, name_table + index * 4)?;
        let name_off = rva_off(file, sections, name_rva)?;
        if cstr(file, name_off)? == wanted {
            let ordinal = read_u16(file, ordinals + index * 2)? as usize;
            if ordinal >= functions_count {
                return None;
            }
            let entry = read_u32(file, functions + ordinal * 4)?;
            if size > 0 && entry >= rva && entry < rva.saturating_add(size) {
                return None;
            }
            return Some(entry);
        }
    }
    None
}

fn relocations(file: &[u8], sections: &[Section], rva: u32, size: u32) -> Result<Vec<(u32, u16)>, MapError> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut off = rva_off(file, sections, rva).ok_or(MapError::Rejected)?;
    let end = off + size as usize;
    if end > file.len() {
        return Err(MapError::Rejected);
    }
    let mut out = Vec::new();
    while off + 8 <= end {
        let page = read_u32(file, off).ok_or(MapError::Rejected)?;
        let block = read_u32(file, off + 4).ok_or(MapError::Rejected)? as usize;
        if block < 8 || off + block > end {
            return Err(MapError::Rejected);
        }
        let mut cursor = off + 8;
        while cursor + 2 <= off + block {
            let entry = read_u16(file, cursor).ok_or(MapError::Rejected)?;
            let kind = entry >> 12;
            if kind == 10 {
                out.push((page + (entry & 0xfff) as u32, entry));
            } else if kind != 0 {
                return Err(MapError::Rejected);
            }
            cursor += 2;
        }
        off += block;
    }
    Ok(out)
}

fn imports(file: &[u8], sections: &[Section], rva: u32) -> Result<Vec<Import>, MapError> {
    if rva == 0 {
        return Err(MapError::Rejected);
    }
    let mut off = rva_off(file, sections, rva).ok_or(MapError::Rejected)?;
    let mut out = Vec::new();
    let mut terminated = false;
    for _ in 0..4 {
        if off + 20 > file.len() {
            return Err(MapError::Rejected);
        }
        let lookup = read_u32(file, off).unwrap();
        let name_rva = read_u32(file, off + 12).unwrap();
        let iat = read_u32(file, off + 16).unwrap();
        if lookup == 0 && name_rva == 0 && iat == 0 {
            terminated = true;
            break;
        }
        let name_off = rva_off(file, sections, name_rva).ok_or(MapError::Rejected)?;
        let dll = cstr(file, name_off).ok_or(MapError::Rejected)?;
        if !dll.eq_ignore_ascii_case("bcrypt.dll") && !dll.eq_ignore_ascii_case("kernel32.dll") {
            return Err(MapError::Rejected);
        }
        let mut thunk = rva_off(file, sections, if lookup == 0 { iat } else { lookup }).ok_or(MapError::Rejected)?;
        let mut slot = 0u32;
        let mut ended = false;
        while slot < 32 {
            let value = read_u64(file, thunk).ok_or(MapError::Rejected)?;
            if value == 0 {
                ended = true;
                break;
            }
            if value & 0x8000_0000_0000_0000 != 0 {
                return Err(MapError::Rejected);
            }
            let hint = rva_off(file, sections, value as u32).ok_or(MapError::Rejected)?;
            let name = cstr(file, hint + 2).ok_or(MapError::Rejected)?;
            let proc = resolve(dll, name).ok_or(MapError::Rejected)?;
            out.push(Import { iat, slot, proc });
            thunk += 8;
            slot += 1;
        }
        if !ended {
            return Err(MapError::Rejected);
        }
        off += 20;
    }
    if !terminated || out.is_empty() {
        return Err(MapError::Rejected);
    }
    Ok(out)
}

fn map_image(file: &[u8], image: &Image) -> Result<Mapped, MapError> {
    let alloc = (image.size as usize + 16 + 0xfff) & !0xfff;
    let mapped = allocate_len(alloc)?;
    unsafe {
        std::ptr::copy_nonoverlapping(file.as_ptr(), mapped.ptr, image.headers as usize);
        for section in &image.sections {
            if section.raw_size == 0 {
                continue;
            }
            std::ptr::copy_nonoverlapping(
                file.as_ptr().add(section.raw as usize),
                mapped.ptr.add(section.va as usize),
                section.raw_size as usize,
            );
        }
        let delta = (mapped.ptr as u64).wrapping_sub(image.base);
        for (target, _) in &image.relocs {
            if *target as usize + 8 > image.size as usize {
                return Err(MapError::Rejected);
            }
            let slot = mapped.ptr.add(*target as usize) as *mut u64;
            let value = slot.read_unaligned();
            slot.write_unaligned(value.wrapping_add(delta));
        }
        for import in &image.imports {
            let slot = import.iat as usize + import.slot as usize * 8;
            if slot + 8 > image.size as usize {
                return Err(MapError::Rejected);
            }
            (mapped.ptr.add(slot) as *mut u64).write_unaligned(import.proc as u64);
        }
    }
    Ok(mapped)
}

fn loopback_port(endpoint: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(endpoint).ok()?;
    let rest = text.strip_prefix("http://127.0.0.1:")?;
    let port = rest.split(['/', '?', '#']).next()?;
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

fn rva_off(file: &[u8], sections: &[Section], rva: u32) -> Option<usize> {
    for section in sections {
        if rva >= section.va && rva - section.va < section.raw_size {
            let off = section.raw as usize + (rva - section.va) as usize;
            if off < file.len() {
                return Some(off);
            }
        }
    }
    None
}

fn cstr(file: &[u8], off: usize) -> Option<&str> {
    let end = file[off..].iter().take(128).position(|byte| *byte == 0)?;
    std::str::from_utf8(&file[off..off + end]).ok()
}

fn read_u16(file: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(file.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32(file: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(file.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64(file: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(file.get(off..off + 8)?.try_into().ok()?))
}

#[cfg(target_os = "windows")]
fn resolve(dll: &str, name: &str) -> Option<*mut c_void> {
    if dll.eq_ignore_ascii_case("bcrypt.dll") {
        return load_proc("bcrypt.dll", name);
    }
    if dll.eq_ignore_ascii_case("kernel32.dll") {
        return load_proc("kernel32.dll", name);
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn resolve(dll: &str, name: &str) -> Option<*mut c_void> {
    load_proc(dll, name)
}

#[cfg(target_os = "windows")]
fn load_proc(dll_name: &str, name: &str) -> Option<*mut c_void> {
    let dll = std::ffi::CString::new(dll_name).ok()?;
    let symbol = std::ffi::CString::new(name).ok()?;
    extern "system" {
        fn LoadLibraryA(name: *const u8) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }
    let module = unsafe { LoadLibraryA(dll.as_ptr() as *const u8) };
    if module.is_null() {
        return None;
    }
    let proc = unsafe { GetProcAddress(module, symbol.as_ptr() as *const u8) };
    if proc.is_null() {
        None
    } else {
        Some(proc)
    }
}

#[cfg(not(target_os = "windows"))]
fn load_proc(_dll_name: &str, _name: &str) -> Option<*mut c_void> {
    None
}

struct Mapped {
    ptr: *mut u8,
    len: usize,
}

#[cfg(target_os = "windows")]
fn allocate(bytes: &[u8]) -> Result<Mapped, MapError> {
    let mapped = allocate_len(bytes.len())?;
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), mapped.ptr, bytes.len()) };
    Ok(mapped)
}

#[cfg(target_os = "windows")]
fn allocate_len(len: usize) -> Result<Mapped, MapError> {
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const PAGE_READWRITE: u32 = 0x04;
    extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
    }
    let ptr = unsafe { VirtualAlloc(std::ptr::null_mut(), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    if ptr.is_null() {
        return Err(MapError::Rejected);
    }
    Ok(Mapped { ptr: ptr as *mut u8, len })
}

#[cfg(target_os = "windows")]
fn protect_execute(ptr: *mut u8, len: usize) -> Result<(), MapError> {
    const PAGE_EXECUTE_READ: u32 = 0x20;
    extern "system" {
        fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
    }
    let mut old = 0u32;
    let ok = unsafe { VirtualProtect(ptr as *mut c_void, len, PAGE_EXECUTE_READ, &mut old) };
    if ok == 0 {
        Err(MapError::Rejected)
    } else {
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn release(ptr: *mut u8, len: usize) {
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    extern "system" {
        fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
    }
    if !ptr.is_null() && len > 0 {
        let mut old = 0u32;
        unsafe {
            VirtualProtect(ptr as *mut c_void, len, PAGE_READWRITE, &mut old);
            std::ptr::write_bytes(ptr, 0, len);
            VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn allocate(_bytes: &[u8]) -> Result<Mapped, MapError> {
    Err(MapError::Rejected)
}

#[cfg(not(target_os = "windows"))]
fn allocate_len(_len: usize) -> Result<Mapped, MapError> {
    Err(MapError::Rejected)
}

#[cfg(not(target_os = "windows"))]
fn protect_execute(_ptr: *mut u8, _len: usize) -> Result<(), MapError> {
    Err(MapError::Rejected)
}

#[cfg(not(target_os = "windows"))]
fn release(_ptr: *mut u8, _len: usize) {}

impl Drop for Mapped {
    fn drop(&mut self) {
        release(self.ptr, self.len);
    }
}

unsafe extern "C" fn net_send(net: *mut c_void, data: *const u8, len: u64) -> i32 {
    if net.is_null() || data.is_null() || len == 0 || len > 8192 {
        return -1;
    }
    let net = unsafe { &mut *(net as *mut Net) };
    let bytes = unsafe { std::slice::from_raw_parts(data, len as usize) };
    match net.stream.write_all(bytes) {
        Ok(()) => len as i32,
        Err(_) => -1,
    }
}

unsafe extern "C" fn net_recv(net: *mut c_void, data: *mut u8, len: u64) -> i32 {
    if net.is_null() || data.is_null() || len == 0 || len > 8192 {
        return -1;
    }
    let net = unsafe { &mut *(net as *mut Net) };
    let bytes = unsafe { std::slice::from_raw_parts_mut(data, len as usize) };
    match net.stream.read(bytes) {
        Ok(0) => 0,
        Ok(read) => read as i32,
        Err(_) => -1,
    }
}
