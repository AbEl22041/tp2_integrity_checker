use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocEntry {
    pub hash: String,
    pub label: String,
}

pub fn is_valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn load_iocs(path: &Path) -> Result<(Vec<IocEntry>, usize), io::Error> {
    let content = fs::read_to_string(path)?;

    let mut entries = Vec::new();
    let mut invalid_count = 0;

    for line in content.lines() {
        let line = line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.splitn(2, ',').collect();

        if parts.len() != 2 {
            invalid_count += 1;
            continue;
        }

        let hash = parts[0].trim().to_lowercase();
        let label = parts[1].trim().to_string();

        if !is_valid_sha256(&hash) {
            invalid_count += 1;
            continue;
        }

        entries.push(IocEntry { hash, label });
    }

    Ok((entries, invalid_count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_sha256_is_accepted() {
        let hash = "70bbeaa0f2d408a45827aa9d5bd58209564a5bd7b61d6c069267c9e9e35f97cd";
        assert!(is_valid_sha256(hash));
    }

    #[test]
    fn short_hash_is_rejected() {
        let hash = "deadbeef";
        assert!(!is_valid_sha256(hash));
    }

    #[test]
    fn non_hex_hash_is_rejected() {
        let hash = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        assert!(!is_valid_sha256(hash));
    }

    #[test]
    fn uppercase_sha256_is_accepted() {
        let hash = "70BBEAA0F2D408A45827AA9D5BD58209564A5BD7B61D6C069267C9E9E35F97CD";
        assert!(is_valid_sha256(hash));
    }
}
