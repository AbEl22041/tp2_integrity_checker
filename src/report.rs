use crate::scanner::{ScanResult, ScanStatus};
use std::fs;
use std::io;
use std::path::Path;

pub fn write_csv_report(results: &[ScanResult], report_path: &Path) -> Result<(), io::Error> {
    if let Some(parent) = report_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut csv = String::from("path,sha256,status,label\n");

    for result in results {
        let hash = result.sha256.clone().unwrap_or_default();

        match &result.status {
            ScanStatus::Clean => {
                csv.push_str(&format!("{},{},CLEAN,\n", result.path, hash));
            }
            ScanStatus::Match(label) => {
                csv.push_str(&format!("{},{},MATCH,{}\n", result.path, hash, label));
            }
            ScanStatus::Error(message) => {
                csv.push_str(&format!("{},,ERROR,{}\n", result.path, message));
            }
        }
    }

    fs::write(report_path, csv)
}
