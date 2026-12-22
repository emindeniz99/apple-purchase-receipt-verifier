//! Review probes (not part of the PR). Writes its inputs to $PROBE_DIR so a
//! Java probe can read the same bytes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

mod common;

use apple_purchase_receipt_verifier::__internal::base64_encode;
use apple_purchase_receipt_verifier::{Config, Verifier};
use common::pki::{self, extension, payload_at, x509_time, Hash, Key, Pki, DAY_MS};
use common::{der, der_int, der_seq, tag};
use std::time::Instant;

const REASON_CODE: &str = "2.5.29.21";
const CRL_NUMBER: &str = "2.5.29.20";
const NOW: i64 = 1_793_836_800_000;

fn dir() -> std::path::PathBuf {
    let d = std::path::PathBuf::from(std::env::var("PROBE_DIR").expect("PROBE_DIR"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn subject(certificate: &[u8]) -> Vec<u8> {
    pki::cert_fields(certificate).subject
}

/// A v2 list with raw entry and extension bytes.
fn raw_list(
    issuer: &[u8],
    key: &Key,
    entries: &[Vec<u8>],
    list_extensions: &[Vec<u8>],
    sign: bool,
) -> Vec<u8> {
    let label = key.label(Hash::Sha256);
    let mut fields = vec![
        der_int(1),
        label.clone(),
        issuer.to_vec(),
        x509_time(NOW - DAY_MS),
        x509_time(NOW + 14 * DAY_MS),
    ];
    if !entries.is_empty() {
        fields.push(der_seq(entries));
    }
    if !list_extensions.is_empty() {
        fields.push(der(tag::CONTEXT_0, &der_seq(list_extensions)));
    }
    let tbs = der_seq(&fields);
    let signature = if sign {
        key.sign(Hash::Sha256, &tbs)
    } else {
        vec![0x42; 256]
    };
    pki::assemble(tbs, &label, &signature)
}

fn entry(serial: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = vec![der(tag::INTEGER, serial), x509_time(NOW - DAY_MS)];
    if !extensions.is_empty() {
        parts.push(der_seq(extensions));
    }
    der_seq(&parts)
}

fn reason(code: u8) -> Vec<u8> {
    extension(REASON_CODE, false, &der(0x0a, &[code]))
}

fn build(root: &[u8], issuers: &[&[u8]], lists: Vec<Vec<u8>>) -> Result<Verifier, String> {
    Config::builder()
        .roots([common::anchor_from_der(root)])
        .revocation_issuers(issuers.iter().map(|i| common::anchor_from_der(i)))
        .revocation_lists(lists)
        .clock(|| NOW)
        .build()
        .map(Verifier::new)
        .map_err(|e| e.detail().to_owned())
}

fn row(name: &str, root: &[u8], issuers: &[&[u8]], lists: Vec<Vec<u8>>, receipt: &str) {
    let start = Instant::now();
    let built = build(root, issuers, lists);
    let took = start.elapsed().as_millis();
    match built {
        Err(e) => println!("{name}: refused ({e}) [{took} ms]"),
        Ok(v) => {
            let verdict = match v.verify_receipt(receipt) {
                Ok(_) => "ok".to_owned(),
                Err(f) => f.reason().as_str().to_owned(),
            };
            println!(
                "{name}: builds; validUntilMs {:?}; receipt {verdict} [{took} ms]",
                v.revocation_valid_until()
            );
        }
    }
}

#[test]
fn probe() {
    let d = dir();
    let pki = Pki::receipt_with(NOW - 365 * DAY_MS, NOW + 365 * DAY_MS, true, true);
    let receipt = base64_encode(&pki.sign_receipt_at(&payload_at("2026-10-01T00:00:00Z"), NOW));
    std::fs::write(d.join("root.der"), &pki.root).unwrap();
    std::fs::write(d.join("intermediate.der"), &pki.intermediate).unwrap();
    std::fs::write(d.join("receipt.b64"), &receipt).unwrap();
    let leaf_serial = pki::cert_fields(&pki.leaf).serial;
    let inter_subject = subject(&pki.intermediate);
    let mut lists: Vec<(String, Vec<u8>)> = Vec::new();

    // Control.
    lists.push((
        "a01-control".into(),
        raw_list(
            &inter_subject,
            &pki.intermediate_key,
            &[entry(&leaf_serial, &[reason(1)])],
            &[extension(CRL_NUMBER, false, &der_int(5))],
            true,
        ),
    ));
    // Pre-authentication cost: one entry with many reasonCode extensions,
    // garbage signature.
    for n in [20_000usize, 60_000] {
        let exts: Vec<Vec<u8>> = (0..n).map(|_| reason(1)).collect();
        lists.push((
            format!("b-dos-reason-{n}"),
            raw_list(
                &inter_subject,
                &pki.intermediate_key,
                &[entry(&leaf_serial, &exts)],
                &[],
                false,
            ),
        ));
        let exts: Vec<Vec<u8>> = (0..n)
            .map(|_| extension(CRL_NUMBER, false, &der_int(5)))
            .collect();
        lists.push((
            format!("b-dos-crlnumber-{n}"),
            raw_list(&inter_subject, &pki.intermediate_key, &[], &exts, false),
        ));
    }
    // Many entries each with a distinct serial (near the 1 MiB cap).
    {
        let entries: Vec<Vec<u8>> = (0..45_000u32)
            .map(|i| entry(&[0x01, (i >> 16) as u8, (i >> 8) as u8, i as u8], &[]))
            .collect();
        lists.push((
            "b-many-entries-45000".into(),
            raw_list(&inter_subject, &pki.intermediate_key, &entries, &[], false),
        ));
    }
    // Outer signatureAlgorithm re-encoded with a long-form length (unsigned
    // bytes), signature valid.
    {
        let good = raw_list(
            &inter_subject,
            &pki.intermediate_key,
            &[entry(&leaf_serial, &[reason(1)])],
            &[],
            true,
        );
        let label = pki.intermediate_key.label(Hash::Sha256);
        // find the last occurrence of the label and re-encode its header
        let at = pki::last_index_of(&good, &label).unwrap();
        let tbs_and_before = &good[..at];
        let after = &good[at + label.len()..];
        let mut relabel = vec![0x30, 0x81, label[1]];
        relabel.extend_from_slice(&label[2..]);
        // rebuild the outer SEQUENCE
        let outer_children_start = {
            // outer header: 30 82 xx xx
            assert_eq!(good[0], 0x30);
            assert_eq!(good[1], 0x82);
            4
        };
        let mut body = tbs_and_before[outer_children_start..].to_vec();
        body.extend_from_slice(&relabel);
        body.extend_from_slice(after);
        lists.push(("c-outer-alg-long-length".into(), der(tag::SEQUENCE, &body)));
    }
    // Serial shapes.
    for (name, serial) in [
        ("d-serial-empty", vec![]),
        ("d-serial-nonminimal", {
            let mut s = vec![0x00];
            s.extend_from_slice(&leaf_serial);
            if leaf_serial[0] & 0x80 != 0 {
                s.insert(0, 0x00);
            }
            s
        }),
    ] {
        lists.push((
            name.into(),
            raw_list(
                &inter_subject,
                &pki.intermediate_key,
                &[entry(&serial, &[reason(1)])],
                &[],
                true,
            ),
        ));
    }
    // Entry with a fourth field; entry extensions empty and critical unknown
    // after reason superseded.
    lists.push((
        "e-superseded-then-critical-unknown".into(),
        raw_list(
            &inter_subject,
            &pki.intermediate_key,
            &[entry(
                &leaf_serial,
                &[reason(4), extension("1.2.3.4", true, &[0x05, 0x00])],
            )],
            &[],
            true,
        ),
    ));
    // reasonCode with a critical flag encoded as FALSE explicitly (non-DER default).
    lists.push((
        "e-reason-superseded-critical-false-explicit".into(),
        raw_list(
            &inter_subject,
            &pki.intermediate_key,
            &[entry(
                &leaf_serial,
                &[der_seq(&[
                    common::der_oid(REASON_CODE),
                    der(tag::BOOLEAN, &[0x00]),
                    der(tag::OCTET_STRING, &der(0x0a, &[4])),
                ])],
            )],
            &[],
            true,
        ),
    ));
    // reasonCode value empty ENUMERATED, and two-octet 00 04 handled in shapes; here: 0A 00
    lists.push((
        "e-reason-empty-enumerated".into(),
        raw_list(
            &inter_subject,
            &pki.intermediate_key,
            &[entry(
                &leaf_serial,
                &[extension(REASON_CODE, false, &der(0x0a, &[]))],
            )],
            &[],
            true,
        ),
    ));
    // version INTEGER 2 (v3) and version non-minimal.
    for (name, version) in [("f-version-2", vec![0x02u8]), ("f-version-0", vec![0x00])] {
        let label = pki.intermediate_key.label(Hash::Sha256);
        let tbs = der_seq(&[
            der(tag::INTEGER, &version),
            label.clone(),
            inter_subject.clone(),
            x509_time(NOW - DAY_MS),
            x509_time(NOW + 14 * DAY_MS),
            der_seq(&[entry(&leaf_serial, &[reason(1)])]),
        ]);
        let sig = pki.intermediate_key.sign(Hash::Sha256, &tbs);
        lists.push((name.into(), pki::assemble(tbs, &label, &sig)));
    }
    // empty revokedCertificates SEQUENCE present; empty crlExtensions.
    {
        let label = pki.intermediate_key.label(Hash::Sha256);
        let tbs = der_seq(&[
            der_int(1),
            label.clone(),
            inter_subject.clone(),
            x509_time(NOW - DAY_MS),
            x509_time(NOW + 14 * DAY_MS),
            der_seq(&[]),
            der(tag::CONTEXT_0, &der_seq(&[])),
        ]);
        let sig = pki.intermediate_key.sign(Hash::Sha256, &tbs);
        lists.push(("f-empty-revoked-empty-exts".into(), pki::assemble(tbs, &label, &sig)));
    }
    // signature BIT STRING with unused bits = 1 (unsigned bytes).
    {
        let label = pki.intermediate_key.label(Hash::Sha256);
        let tbs = der_seq(&[
            der_int(1),
            label.clone(),
            inter_subject.clone(),
            x509_time(NOW - DAY_MS),
            x509_time(NOW + 14 * DAY_MS),
            der_seq(&[entry(&leaf_serial, &[reason(1)])]),
        ]);
        let sig = pki.intermediate_key.sign(Hash::Sha256, &tbs);
        let mut bits = vec![0x00];
        bits.extend_from_slice(&sig);
        bits.push(0x00);
        bits[0] = 0x08 - 0x08; // keep 0 but one extra zero octet appended
        lists.push((
            "g-signature-extra-zero-octet".into(),
            der_seq(&[tbs, label, der(tag::BIT_STRING, &bits)]),
        ));
    }

    for (name, list) in &lists {
        std::fs::write(d.join(format!("{name}.crl")), list).unwrap();
        row(name, &pki.root, &[&pki.intermediate], vec![list.clone()], &receipt);
    }

    // Scenario 2: two intermediates, one subject and key, two serials; the
    // root's list revokes A only.
    let inter_b = pki::test_pki_cert(
        "Fake WWDR CA",
        &pki.intermediate_key,
        "Fake Apple Inc Root",
        &pki.root_key,
        true,
        Some("1.2.840.113635.100.6.2.1"),
        NOW - 365 * DAY_MS,
        NOW + 365 * DAY_MS,
    );
    let a_serial = pki::cert_fields(&pki.intermediate).serial;
    let root_list = raw_list(
        &subject(&pki.root),
        &pki.root_key,
        &[entry(&a_serial, &[reason(1)])],
        &[],
        true,
    );
    std::fs::write(d.join("s2-rootlist.crl.bin"), &root_list).unwrap();
    std::fs::write(d.join("s2-inter-b.der"), &inter_b).unwrap();
    let payload = payload_at("2026-10-01T00:00:00Z");
    for (name, bag) in [
        ("s2-bag-A-B", vec![pki.leaf.clone(), pki.intermediate.clone(), inter_b.clone(), pki.root.clone()]),
        ("s2-bag-B-A", vec![pki.leaf.clone(), inter_b.clone(), pki.intermediate.clone(), pki.root.clone()]),
        ("s2-bag-A-only", vec![pki.leaf.clone(), pki.intermediate.clone(), pki.root.clone()]),
        ("s2-bag-B-only", vec![pki.leaf.clone(), inter_b.clone(), pki.root.clone()]),
    ] {
        let r = base64_encode(&pki::sign_receipt_as(
            &payload,
            NOW,
            &pki.leaf_key,
            Hash::Sha256,
            &[&pki.leaf],
            &bag,
        ));
        std::fs::write(d.join(format!("{name}.receipt")), &r).unwrap();
        row(name, &pki.root, &[], vec![root_list.clone()], &r);
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn outcome(root: &[u8], issuer: &[u8], list: Vec<u8>, receipt: &str) -> String {
    match build(root, &[issuer], vec![list]) {
        Err(_) => "refused".to_owned(),
        Ok(v) => {
            let verdict = match v.verify_receipt(receipt) {
                Ok(_) => "ok".to_owned(),
                Err(f) => f.reason().as_str().to_owned(),
            };
            format!("builds {:?} {verdict}", v.revocation_valid_until())
        }
    }
}

/// Mutates one or two bytes of a signed list's TBSCertList, signs it again,
/// and records the core's answer; the Java probe reads the same lists.
#[test]
fn fuzz_differential() {
    use std::io::Write;
    let d = dir();
    let pki = Pki::receipt_with(NOW - 365 * DAY_MS, NOW + 365 * DAY_MS, true, true);
    let receipt = base64_encode(&pki.sign_receipt_at(&payload_at("2026-10-01T00:00:00Z"), NOW));
    std::fs::write(d.join("fz-root.der"), &pki.root).unwrap();
    std::fs::write(d.join("fz-intermediate.der"), &pki.intermediate).unwrap();
    std::fs::write(d.join("fz-receipt.b64"), &receipt).unwrap();
    let leaf_serial = pki::cert_fields(&pki.leaf).serial;
    let label = pki.intermediate_key.label(Hash::Sha256);
    let invalidity = extension("2.5.29.24", false, &der(tag::GENERALIZED_TIME, b"20261001000000Z"));
    let bases: Vec<Vec<u8>> = [1u8, 4, 6]
        .iter()
        .map(|code| {
            der_seq(&[
                der_int(1),
                label.clone(),
                subject(&pki.intermediate),
                x509_time(NOW - DAY_MS),
                x509_time(NOW + 14 * DAY_MS),
                der_seq(&[
                    entry(&[0x12, 0x34], &[reason(6)]),
                    entry(&leaf_serial, &[reason(*code), invalidity.clone()]),
                    entry(&[0x56], &[]),
                ]),
                der(
                    tag::CONTEXT_0,
                    &der_seq(&[
                        extension(CRL_NUMBER, false, &der_int(5)),
                        extension("1.2.3.4", false, &[0x05, 0x00]),
                    ]),
                ),
            ])
        })
        .collect();
    let values = [0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08, 0x0a, 0x17, 0x18, 0x30, 0x7f, 0x80, 0x81, 0xa0, 0xff];
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut lists = std::fs::File::create(d.join("fz-lists.bin")).unwrap();
    let mut out = std::fs::File::create(d.join("fz-core.txt")).unwrap();
    let count: usize = std::env::var("FZ_COUNT").ok().and_then(|v| v.parse().ok()).unwrap_or(6000);
    for i in 0..count {
        let mut tbs = bases[i % bases.len()].clone();
        // skip the issuer Name region? no: keep everything in play.
        let edits = 1 + (rng.next() % 2) as usize;
        let mut note = String::new();
        for _ in 0..edits {
            let at = (rng.next() as usize) % tbs.len();
            let old = tbs[at];
            let new = match rng.next() % 4 {
                0 => old.wrapping_add(1),
                1 => old.wrapping_sub(1),
                2 => old ^ (1 << (rng.next() % 8)),
                _ => values[(rng.next() as usize) % values.len()],
            };
            tbs[at] = new;
            note.push_str(&format!(" {at}:{old:02x}>{new:02x}"));
        }
        let signature = pki.intermediate_key.sign(Hash::Sha256, &tbs);
        let list = pki::assemble(tbs, &label, &signature);
        lists.write_all(&(list.len() as u32).to_be_bytes()).unwrap();
        lists.write_all(&list).unwrap();
        let result = outcome(&pki.root, &pki.intermediate, list, &receipt);
        writeln!(out, "{i} {result} |{note}").unwrap();
    }
    for (n, base) in bases.iter().enumerate() {
        std::fs::write(d.join(format!("fz-base-{n}.tbs")), base).unwrap();
    }
}

/// Unsigned mutations of a whole list: nothing may crash or panic.
#[test]
fn fuzz_unsigned() {
    let pki = Pki::receipt_with(NOW - 365 * DAY_MS, NOW + 365 * DAY_MS, true, true);
    let leaf_serial = pki::cert_fields(&pki.leaf).serial;
    let base = raw_list(
        &subject(&pki.intermediate),
        &pki.intermediate_key,
        &[entry(&leaf_serial, &[reason(1)]), entry(&[0x05], &[reason(6), extension("2.5.29.29", true, &[0x30, 0x00])])],
        &[
            extension(CRL_NUMBER, false, &der_int(5)),
            extension("2.5.29.35", false, &der_seq(&[der(0x80, &[1, 2, 3, 4])])),
            extension("2.5.29.28", true, &der_seq(&[])),
        ],
        true,
    );
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let mut built = 0usize;
    let count: usize = std::env::var("FZ_COUNT").ok().and_then(|v| v.parse().ok()).unwrap_or(300_000);
    for _ in 0..count {
        let mut list = base.clone();
        match rng.next() % 5 {
            0 => {
                let n = (rng.next() as usize) % list.len();
                list.truncate(n);
            }
            1 => {
                let at = (rng.next() as usize) % list.len();
                let len = (rng.next() as usize) % 8;
                let end = (at + len).min(list.len());
                list.drain(at..end);
            }
            2 => {
                let at = (rng.next() as usize) % list.len();
                let from = (rng.next() as usize) % list.len();
                let len = ((rng.next() as usize) % 32).min(list.len() - from);
                let chunk = list[from..from + len].to_vec();
                list.splice(at..at, chunk);
            }
            _ => {
                for _ in 0..1 + rng.next() % 3 {
                    let at = (rng.next() as usize) % list.len();
                    list[at] = rng.next() as u8;
                }
            }
        }
        if build(&pki.root, &[&pki.intermediate], vec![list]).is_ok() {
            built += 1;
        }
    }
    println!("fuzz_unsigned: {count} lists, {built} built");
}

/// Times a configuration build around each `*.crl` of $HOSTILE_DIR.
#[test]
fn time_dir() {
    let Ok(d) = std::env::var("HOSTILE_DIR") else { return };
    let d = std::path::PathBuf::from(d);
    let root = std::fs::read(d.join("root.der")).unwrap();
    let inter = std::fs::read(d.join("intermediate.der")).unwrap();
    let receipt = std::fs::read_to_string(d.join("receipt.b64")).unwrap();
    let mut lists: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "crl"))
        .collect();
    lists.sort();
    for path in lists {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        row(&name, &root, &[&inter], vec![std::fs::read(&path).unwrap()], &receipt);
    }
}
