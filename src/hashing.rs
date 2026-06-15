use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::Path;

pub fn hash_file_sha256(path: &Path) -> Result<String, io::Error> {
    let data = fs::read(path)?;

    let mut hasher = Sha256::new();
    hasher.update(&data);

    let result = hasher.finalize();
    Ok(format!("{:x}", result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_sha256_has_64_characters() {
        let path = Path::new("samples/files/clean_readme.txt");

        if path.exists() {
            let hash = hash_file_sha256(path).unwrap();
            assert_eq!(hash.len(), 64);
        }
    }
}
