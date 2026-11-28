pub mod bridge;
pub mod crypto;
pub mod image;
pub mod prologue;
pub mod transport;
pub mod verify;

#[cfg(test)]
mod source_tests {
    #[test]
    fn image_module_has_no_file_writer() {
        let source = include_str!("image.rs");
        assert!(!source.contains("File::create"));
        assert!(!source.contains("fs::write"));
        assert!(!source.contains("OpenOptions"));
    }
}
