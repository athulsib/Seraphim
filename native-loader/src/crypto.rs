use aes_gcm::aead::Aead;
use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

pub struct NativeKey(Vec<u8>);

impl Drop for NativeKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub fn derive_native(shared: &[u8], nonce_c: &[u8], nonce_s: &[u8]) -> NativeKey {
    let mut salt = Vec::with_capacity(nonce_c.len() + nonce_s.len());
    salt.extend_from_slice(nonce_c);
    salt.extend_from_slice(nonce_s);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut okm = vec![0u8; 32];
    hk.expand(b"seraphim-native-v3", &mut okm).expect("hkdf");
    salt.zeroize();
    NativeKey(okm)
}

pub fn seal(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let nonce = GenericArray::from_slice(&[9u8; 12]);
    let mut packed = nonce.to_vec();
    packed.extend(cipher.encrypt(nonce, plaintext).expect("seal"));
    packed
}

pub fn open(key: &[u8], packed: &[u8]) -> Result<Vec<u8>, ()> {
    if packed.len() < 12 + 16 {
        return Err(());
    }
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let nonce = GenericArray::from_slice(&packed[..12]);
    cipher.decrypt(nonce, &packed[12..]).map_err(|_| ())
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = vec![0u8; length];
    hk.expand(info, &mut okm).expect("hkdf");
    okm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let info = [0xf0u8, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let okm = hkdf_sha256(&ikm, &salt, &info, 42);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn other_key_cannot_open() {
        let mut key_a = [3u8; 32];
        let key_b = [4u8; 32];
        let sealed = seal(&key_a, b"class-bytes");
        assert_eq!(open(&key_a, &sealed).unwrap(), b"class-bytes");
        assert!(open(&key_b, &sealed).is_err());
        key_a.zeroize();
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
