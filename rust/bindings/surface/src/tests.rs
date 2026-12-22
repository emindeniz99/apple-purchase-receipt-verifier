//! The unit tests of this crate. They sit in a file of their own so that
//! the code-scanning configuration (`.github/codeql/codeql-config.yml`) can
//! leave them out by path while `lib.rs` stays in scope.

use super::{core_api, Environment, Reason, Verifier};
use std::path::PathBuf;

fn fixture(relative: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../fixtures")
        .join(relative);
    std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn g5() -> Vec<u8> {
    let text = String::from_utf8(fixture("public-receipts/receipt-sandbox-g5.b64")).unwrap();
    text.split_whitespace().collect::<String>().into_bytes()
}

#[test]
fn an_empty_root_list_means_the_three_apple_roots() {
    let verifier = Verifier::new(&[]).unwrap();
    let receipt = verifier.verify_receipt(&g5(), 0).unwrap();
    assert_eq!(receipt.receipt_type.as_deref(), Some("ProductionSandbox"));
}

#[test]
fn a_root_that_is_not_a_certificate_is_named_by_its_index() {
    let root = fixture("../certs/AppleIncRootCertificate.cer");
    let error = Verifier::new(&[root, b"not a certificate".to_vec()]).unwrap_err();
    assert!(error.message.starts_with("roots[1]: "), "{}", error.message);
}

/// PEM as certificate tools print it: base64 in 64-column lines between
/// `CERTIFICATE` lines.
fn pem(der: &[u8]) -> Vec<u8> {
    let body = core_api::__internal::base64_encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out.into_bytes()
}

#[test]
fn a_root_reaches_the_core_as_der_or_pem_bytes_and_verifies_the_same() {
    // `init` hands each decoded root to the core as it came; the core
    // reads DER or PEM. A PEM bundle is one entry holding every root.
    let ders: Vec<Vec<u8>> = [
        "AppleIncRootCertificate.cer",
        "AppleRootCA-G2.cer",
        "AppleRootCA-G3.cer",
    ]
    .iter()
    .map(|name| fixture(&format!("../certs/{name}")))
    .collect();
    let pems: Vec<Vec<u8>> = ders.iter().map(|der| pem(der)).collect();
    let bundle = vec![pems.concat()];
    let expected = Verifier::new(&ders)
        .unwrap()
        .verify_receipt(&g5(), 0)
        .unwrap();
    for roots in [&pems, &bundle] {
        let verifier = Verifier::new(roots).unwrap();
        assert_eq!(verifier.verify_receipt(&g5(), 0).unwrap(), expected);
    }
    let empty = b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----".to_vec();
    let error = Verifier::new(&[pems[0].clone(), empty]).unwrap_err();
    assert!(error.message.starts_with("roots[1]: "), "{}", error.message);
}

#[test]
fn a_refused_issuer_is_named_by_the_entry_given_not_the_certificate() {
    // The core counts certificates; a PEM bundle is one entry holding
    // several, so its index must be mapped back to the entry.
    let read = |name: &str| fixture(&format!("generated-0.7/revocation/{name}.der"));
    let roots = [read("root")];
    let refused = |issuers: Vec<Vec<u8>>| {
        let revocation = super::Revocation {
            issuers,
            ..super::Revocation::default()
        };
        Verifier::with_revocation(&roots, &revocation)
            .unwrap_err()
            .message
    };
    let bundle = [
        pem(&read("intermediate")),
        pem(&read("intermediate-second")),
    ]
    .concat();
    let message = refused(vec![bundle, read("intermediate-without-crl-sign")]);
    assert!(message.starts_with("revocation_issuers[1]: "), "{message}");
    let bundle = [
        pem(&read("intermediate")),
        pem(&read("intermediate-without-crl-sign")),
    ]
    .concat();
    let message = refused(vec![read("intermediate-second"), bundle]);
    assert!(
        message.starts_with("revocation_issuers[1] (certificate 2 of its PEM text): "),
        "{message}"
    );
}

#[test]
fn revocation_settings_reach_the_core_and_its_answers_come_back() {
    // Apple's roots by default: the four built-in lists, none held.
    let verifier = Verifier::new(&[]).unwrap();
    assert_eq!(verifier.revocation_urls().len(), 4);
    assert_eq!(verifier.revocation_valid_until_ms(), None);
    // A distrusted signer: the genuine sandbox receipt is revoked.
    let revoked = Verifier::with_revocation(
        &[],
        &super::Revocation {
            distrust: vec![(
                "c4c7a18465d55f4f7d20ff2a525bceafb55d860fc3b59a1981b04783fd74f96b".to_owned(),
                "7D3920094EBEF3F8EFCA6C10EA8E4303".to_owned(),
            )],
            ..super::Revocation::default()
        },
    )
    .unwrap();
    let failure = revoked.verify_receipt(&g5(), 0).unwrap_err();
    assert_eq!(failure.reason(), Reason::CertificateRevoked);
    // The core's refusal, with its index.
    let error = Verifier::with_revocation(
        &[],
        &super::Revocation {
            lists: vec![b"not a list".to_vec()],
            ..super::Revocation::default()
        },
    )
    .unwrap_err();
    assert!(
        error.message.starts_with("revocation_lists[0]: "),
        "{}",
        error.message
    );
    let error = Verifier::with_revocation(
        &[],
        &super::Revocation {
            issuers: vec![b"not a certificate".to_vec()],
            ..super::Revocation::default()
        },
    )
    .unwrap_err();
    assert!(
        error.message.starts_with("revocation_issuers[0]: "),
        "{}",
        error.message
    );
}

#[test]
fn bytes_that_are_not_utf8_are_input_and_fail_as_the_core_says() {
    let verifier = Verifier::new(&[]).unwrap();
    let failure = verifier
        .verify_receipt(&[0x4d, 0xff, 0xfe, 0x3d], 0)
        .unwrap_err();
    assert_eq!(failure.reason(), Reason::Malformed);
    assert!(failure.message().contains("receipt is not valid base64"));
    let failure = verifier.verify_signed_data(b"e\xff.e.e", 0).unwrap_err();
    assert_eq!(failure.reason(), Reason::Malformed);
    let answer = verifier.verify_receipt_endpoint(Environment::Sandbox, b"{\xff}", 0);
    assert_eq!(answer, "{\"status\":21002}");
}

#[test]
fn a_call_by_clock_answers_as_a_call_at_an_instant_for_dated_input() {
    // A dated receipt and a JWS with its signedDate never need the
    // clock, so the system clock's path and a pinned instant agree.
    let verifier = Verifier::new(&[]).unwrap();
    assert_eq!(
        verifier.verify_receipt_by_clock(&g5()),
        verifier.verify_receipt(&g5(), 0)
    );
    assert_eq!(
        verifier.verify_signed_data_by_clock(b"a.b"),
        verifier.verify_signed_data(b"a.b", 0)
    );
    let answer = verifier.verify_receipt_endpoint_by_clock(Environment::Sandbox, b"{}");
    assert_eq!(answer, "{\"status\":21002}");
}

fn system_now() -> i64 {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(since_epoch.as_millis()).unwrap()
}

#[test]
fn a_call_by_clock_reads_the_system_clock_when_the_input_needs_the_time() {
    // A receipt with no creation date is judged at the system clock.
    // Its chain is valid from 2024-01-01 to 2050-01-01, so this expects
    // a verified receipt only until then; a stand-in such as the epoch
    // falls outside it.
    let root = fixture("generated-0.7/divergence-receipt-root.der");
    let verifier = Verifier::new(&[root]).unwrap();
    let receipt =
        core_api::__internal::base64_encode(&fixture("generated-0.7/receipt-no-creation-date.der"));
    assert!(verifier.verify_receipt_by_clock(receipt.as_bytes()).is_ok());

    // A valid body's request_date is the system clock's time during the
    // call.
    let body = format!("{{\"receipt-data\":\"{receipt}\"}}");
    let before = system_now();
    let answer = verifier.verify_receipt_endpoint_by_clock(Environment::Sandbox, body.as_bytes());
    let after = system_now();
    assert!(answer.contains("\"status\":0"), "{answer}");
    let marker = "\"request_date_ms\":\"";
    let start = answer.find(marker).unwrap() + marker.len();
    let length = answer[start..].find('"').unwrap();
    let request_date: i64 = answer[start..start + length].parse().unwrap();
    assert!(
        (before..=after).contains(&request_date),
        "{before} <= {request_date} <= {after}"
    );
}

#[test]
fn the_instant_of_each_call_is_its_own_argument() {
    // The endpoint's request_date is the one output that shows now_ms.
    let verifier = Verifier::new(&[]).unwrap();
    let body = format!(
        "{{\"receipt-data\":\"{}\"}}",
        String::from_utf8(g5()).unwrap()
    );
    for now in [1_600_000_000_000_i64, 1_700_000_000_000] {
        let answer = verifier.verify_receipt_endpoint(Environment::Sandbox, body.as_bytes(), now);
        assert!(
            answer.contains(&format!("\"request_date_ms\":\"{now}\"")),
            "{answer}"
        );
    }
    // Each thread its own instant.
    let handles: Vec<_> = (0..4_i64)
        .map(|i| {
            let verifier = verifier.clone();
            let body = body.clone();
            std::thread::spawn(move || {
                let now = 1_650_000_000_000 + i * 1_000;
                for _ in 0..3 {
                    let answer = verifier.verify_receipt_endpoint(
                        Environment::Sandbox,
                        body.as_bytes(),
                        now,
                    );
                    assert!(answer.contains(&format!("\"request_date_ms\":\"{now}\"")));
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
}
