mod hashing;
mod ioc;
mod report;
mod scanner;

use std::env;
use std::path::Path;

fn print_usage() {
    println!(
        "Usage:
tp2_integrity_checker --target <FILE_OR_DIRECTORY> --ioc <IOC_FILE> --report <REPORT_FILE>"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() != 7 {
        print_usage();
        return;
    }

    let mut target = "";
    let mut ioc_file = "";
    let mut report_file = "";

    let mut i = 1;

    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                target = &args[i + 1];
                i += 2;
            }
            "--ioc" => {
                ioc_file = &args[i + 1];
                i += 2;
            }
            "--report" => {
                report_file = &args[i + 1];
                i += 2;
            }
            _ => {
                print_usage();
                return;
            }
        }
    }

    let target_path = Path::new(target);
    let ioc_path = Path::new(ioc_file);
    let report_path = Path::new(report_file);

    let (iocs, invalid_count) = match ioc::load_iocs(ioc_path) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("Error loading IOC file: {}", error);
            return;
        }
    };

    let results = scanner::scan_target(target_path, &iocs);

    let matches_found = results
        .iter()
        .filter(|r| matches!(r.status, scanner::ScanStatus::Match(_)))
        .count();

    println!("TP2 File Integrity Checker and IOC Matcher");
    println!("Target: {}", target);
    println!("IOC file: {}", ioc_file);
    println!("Report: {}", report_file);

    println!("\nSummary:");
    println!("* Files scanned: {}", results.len());
    println!("* IOC entries loaded: {}", iocs.len());
    println!("* Invalid IOC lines: {}", invalid_count);
    println!("* Matches found: {}", matches_found);

    println!("\nMatches:");

    for result in &results {
        if let scanner::ScanStatus::Match(label) = &result.status {
            println!("[ALERT] {}", result.path);

            if let Some(hash) = &result.sha256 {
                println!("SHA-256: {}", hash);
            }

            println!("IOC label: {}", label);
        }
    }

    match report::write_csv_report(&results, report_path) {
        Ok(_) => println!("\nCSV report written to {}", report_file),
        Err(error) => eprintln!("Report error: {}", error),
    }
}
