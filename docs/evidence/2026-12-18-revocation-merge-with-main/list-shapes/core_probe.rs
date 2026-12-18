// The core's side of the list probe. Copy it to rust/examples/ and run it
// with the directory that holds the lists (README.md beside this file):
//
//   cargo run --locked --example core_probe -- <directory>
//
// For every `*.crl` in the directory, in name order, it builds a
// configuration from the test root (`root.der`), the test intermediate as
// an added issuer (`intermediate.der`) and that one list, then verifies
// the test receipt (`receipt.b64`) at 2026-11-05T00:00:00Z. One row each:
// whether the configuration builds, `revocation_valid_until` in epoch
// milliseconds, and the receipt's verdict. JProbe.java prints the same
// rows for the Java implementation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use apple_purchase_receipt_verifier::{Config, TrustAnchor, Verifier};
use std::path::{Path, PathBuf};

/// 2026-11-05T00:00:00Z, inside the test PKI's validity.
const NOW: i64 = 1_793_836_800_000;

fn anchor(dir: &Path, name: &str) -> TrustAnchor {
    let der = std::fs::read(dir.join(name)).unwrap();
    TrustAnchor::from_der_or_pem(&der).unwrap().remove(0)
}

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("the directory of lists"));
    let receipt = std::fs::read_to_string(dir.join("receipt.b64")).unwrap();
    let mut lists: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "crl"))
        .collect();
    lists.sort();
    for path in lists {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let config = Config::builder()
            .roots([anchor(&dir, "root.der")])
            .revocation_issuers([anchor(&dir, "intermediate.der")])
            .revocation_lists([std::fs::read(&path).unwrap()])
            .clock(|| NOW)
            .build();
        match config {
            Err(error) => println!("{name}: refused ({})", error.detail()),
            Ok(config) => {
                let verifier = Verifier::new(config);
                let verdict = match verifier.verify_receipt(receipt.trim()) {
                    Ok(_) => "ok",
                    Err(failure) => failure.reason().as_str(),
                };
                println!(
                    "{name}: builds; validUntilMs {:?}; receipt {verdict}",
                    verifier.revocation_valid_until()
                );
            }
        }
    }
}
