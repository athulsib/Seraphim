pub struct Evidence {
    pub preloader: String,
    pub runtime: String,
    pub image: String,
}

pub fn collect(preloader: &[u8], runtime: &[u8], image: &[u8]) -> Evidence {
    Evidence {
        preloader: sha(preloader),
        runtime: sha(runtime),
        image: sha(image),
    }
}

fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_is_a_signal_not_a_file() {
        let evidence = collect(b"pre", b"run", b"img");
        assert_eq!(evidence.preloader.len(), 64);
        assert_ne!(evidence.runtime, evidence.image);
    }
}
