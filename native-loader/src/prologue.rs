use zeroize::Zeroize;

use crate::crypto;

pub fn open_in_place(body: &mut [u8], key: &mut [u8]) -> Result<(), ()> {
    if key.len() != 32 {
        key.zeroize();
        return Err(());
    }
    let opened = match crypto::open(key, body) {
        Ok(plain) => plain,
        Err(()) => {
            key.zeroize();
            return Err(());
        }
    };
    key.zeroize();
    if opened.len() > body.len() {
        return Err(());
    }
    body[..opened.len()].copy_from_slice(&opened);
    for byte in &mut body[opened.len()..] {
        *byte = 0;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{open, seal};

    #[test]
    fn prologue_decrypts_the_body_and_wipes_the_key() {
        let mut key = [9u8; 32];
        let sealed = seal(&key, b"image-body");
        let mut body = sealed.clone();
        open_in_place(&mut body, &mut key).unwrap();
        assert!(body.starts_with(b"image-body"));
        assert_eq!(key, [0u8; 32]);
        let mut other = [8u8; 32];
        let mut rejected = sealed.clone();
        assert!(open_in_place(&mut rejected, &mut other).is_err());
        assert_eq!(other, [0u8; 32]);
        assert_eq!(open(&[9u8; 32], &sealed).unwrap(), b"image-body");
    }
}
