use crate::prologue;

pub fn enter_region(body: &mut [u8], key: &mut [u8]) -> i32 {
    match prologue::open_in_place(body, key) {
        Ok(()) => 0,
        Err(()) => -1,
    }
}
