use rustls::pki_types::ServerName;

pub fn accepts_host(host: &str) -> bool {
    ServerName::try_from(host).is_ok()
}

pub fn pin_matches(expected: &[u8], actual: &[u8]) -> bool {
    !expected.is_empty() && expected == actual
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_and_host() {
        assert!(accepts_host("example.com"));
        assert!(!accepts_host(""));
        assert!(pin_matches(&[1, 2], &[1, 2]));
        assert!(!pin_matches(&[1], &[2]));
    }
}
