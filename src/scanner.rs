use crate::hashing::hash_file_sha256;
use crate::ioc::IocEntry;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    Clean,
    Match(String),
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    pub path: String,
    pub sha256: Option<String>,
    pub status: ScanStatus,
}

pub fn scan_target(target: &Path, iocs: &[IocEntry]) -> Vec<ScanResult> {
    let mut results = Vec::new();

    if target.is_file() {
        results.push(scan_file(target, iocs));
        return results;
    }

    if target.is_dir() {
        match fs::read_dir(target) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => {
                            let path = entry.path();

                            if path.is_file() {
                                results.push(scan_file(&path, iocs));
                            }
                        }
                        Err(error) => {
                            results.push(ScanResult {
                                path: target.display().to_string(),
                                sha256: None,
                                status: ScanStatus::Error(error.to_string()),
                            });
                        }
                    }
                }
            }
            Err(error) => {
                results.push(ScanResult {
                    path: target.display().to_string(),
                    sha256: None,
                    status: ScanStatus::Error(error.to_string()),
                });
            }
        }

        return results;
    }

    results.push(ScanResult {
        path: target.display().to_string(),
        sha256: None,
        status: ScanStatus::Error("Target is not a file or directory".to_string()),
    });

    results
}

fn scan_file(path: &Path, iocs: &[IocEntry]) -> ScanResult {
    match hash_file_sha256(path) {
        Ok(hash) => {
            for ioc in iocs {
                if hash == ioc.hash {
                    return ScanResult {
                        path: path.display().to_string(),
                        sha256: Some(hash),
                        status: ScanStatus::Match(ioc.label.clone()),
                    };
                }
            }

            ScanResult {
                path: path.display().to_string(),
                sha256: Some(hash),
                status: ScanStatus::Clean,
            }
        }
        Err(error) => ScanResult {
            path: path.display().to_string(),
            sha256: None,
            status: ScanStatus::Error(error.to_string()),
        },
    }
}
