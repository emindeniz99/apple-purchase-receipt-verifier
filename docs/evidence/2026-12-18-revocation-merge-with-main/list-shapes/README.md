# Thirty list shapes: the core and Java on the same signed lists

A review of pull request #535 on 2026-12-18 minted 30 revocation lists
from a test PKI and ran each through the core and through the Java
implementation under BouncyCastle 1.86 and 1.87. The note is
[2026-12-18-revocation-merge-with-main.md](../../2026-12-18-revocation-merge-with-main.md),
"Thirty list shapes".

| File | What it is |
|---|---|
| `root.der`, `intermediate.der` | The test PKI: "Fake Apple Inc Root" and "Fake WWDR CA", which carries the WWDR marker and signs every list here. |
| `receipt.b64` | A receipt the same PKI signed, with generated contents. Its signer's serial is 03EA. |
| `01-control.crl` to `30-next-gen-leap-feb29-2027.crl` | The lists, 396 to 423 bytes each: the control with one field changed (table below). |
| `core_probe.rs` | For each list, does the core build a configuration, what `revocation_valid_until` does it state, and what does the receipt answer? |
| `JProbe.java` | The same three questions for the Java implementation. |
| `core.txt` | The core's rows. |
| `java-1.86.txt`, `java-1.87.txt` | Java's rows under each BouncyCastle release. |

## The lists

The control is a version 2 list of the intermediate with CRL Number 5,
`thisUpdate` 2026-11-04, `nextUpdate` 2026-11-19 and one entry: serial
03EA, the receipt's signer, keyCompromise. Both probes read the clock as
2026-11-05T00:00:00Z. "Held" means the verifier states a
`revocationValidUntil`; "ignored" means it states none, so the list
takes no part. "Refused" means the configuration does not build.

| List | What differs from the control | Core | Java, 1.86 | Java, 1.87 |
|---|---|---|---|---|
| 01 | nothing: the control | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 02 | `revocationDate` UTCTime `261301000000Z` (month 13) | held, `CERTIFICATE_REVOKED` | refused | refused |
| 03 | `revocationDate` UTCTime `260230000000Z` (30 February) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | refused |
| 04 | `nextUpdate` UTCTime `271301000000Z` (month 13) | ignored, ok | refused | refused |
| 05 | `nextUpdate` GeneralizedTime `20270101000000.0` (a fraction, no zone) | ignored, ok | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 06 | `nextUpdate` GeneralizedTime `20270101000000.5Z` (a fraction) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 07 | `nextUpdate` UTCTime `270101000000+0100` (an offset) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 08 | `thisUpdate` UTCTime `2611040000+0000` (no seconds, an offset) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 09 | `nextUpdate` UTCTime `ZZZZZZZZZZZZZ` | ignored, ok | refused | refused |
| 10 | `thisUpdate` GeneralizedTime `2026110400000000` (16 digits, no zone) | refused | refused | refused |
| 11 | reasonCode `0A 02 00 08` (removeFromCRL, not minimal) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 12 | reasonCode `0A 01 08 05 00` (removeFromCRL, then a NULL) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 13 | reasonCode `02 01 08` (an INTEGER 8) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 14 | reasonCode removeFromCRL, critical | held, ok | held, ok | held, ok |
| 15 | reasonCode removeFromCRL | held, ok | held, ok | held, ok |
| 16 | a critical list extension 1.2.3.4, its BOOLEAN encoded `01` | ignored, ok | ignored, ok | ignored, ok |
| 17 | a list extension 1.2.3.4, its BOOLEAN encoded `00` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 18 | `thisUpdate` UTCTime `261104000060Z` (second 60) | refused | refused | refused |
| 19 | `revokedCertificates` with a BER indefinite length | held, `CERTIFICATE_REVOKED` | refused | refused |
| 20 | `nextUpdate` GeneralizedTime `20270101000000-0530` (an offset) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 21 | `nextUpdate` GeneralizedTime `20270101000000Q` (15 octets, no zone) | ignored, ok | refused | refused |
| 22 | `revocationDate` UTCTime `ZZZZZZZZZZZZZ` | held, `CERTIFICATE_REVOKED` | refused | refused |
| 23 | `nextUpdate` GeneralizedTime `20270101000000,5Z` (a comma fraction) | ignored, ok | ignored, ok | ignored, ok |
| 24 | `thisUpdate` UTCTime `261103240000Z` (hour 24) | refused | refused | refused |
| 25 | reasonCode `0A 81 01 08` (removeFromCRL, a long-form length) | held, ok | held, ok | held, ok |
| 26 | reasonCode certificateHold | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 27 | entry extensions an empty SEQUENCE, no reasonCode | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 28 | `nextUpdate` UTCTime `491231235959Z` (read as 2049) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 29 | `nextUpdate` UTCTime `501231235959Z` (read as 1950) | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` | held, `CERTIFICATE_REVOKED` |
| 30 | `nextUpdate` GeneralizedTime `20270229000000Z` (29 February 2027) | ignored, ok | held, `CERTIFICATE_REVOKED` | refused |

Nine rows differ: 02, 03, 04, 05, 09, 19, 21, 22 and 30. Row 03 differs
under 1.87 alone. Row 30 differs under both releases, each in its own
way.

## Reproduce

From `$REPO` at the commit that added this folder. `$SCRATCH` holds every
output.

The core. Cargo builds an example only from `rust/examples/`, so the
probe goes there for the run:

```sh
E="$REPO/docs/evidence/2026-12-18-revocation-merge-with-main/list-shapes"
cp "$E/core_probe.rs" "$REPO/rust/examples/core_probe.rs"
(cd "$REPO/rust" && CARGO_TARGET_DIR="$SCRATCH/target" \
  cargo run --locked --example core_probe -- "$E") > "$SCRATCH/core.txt"
rm "$REPO/rust/examples/core_probe.rs"
cmp "$SCRATCH/core.txt" "$E/core.txt"
```

Java, once per BouncyCastle release. The first line of each output names
the JVM's time zone, so the run sets it:

```sh
mvn -B -q -f "$REPO/java/pom.xml" compile
mvn -B -q -f "$REPO/java/pom.xml" dependency:build-classpath \
  -Dbouncycastle.version=1.86 -Dmdep.outputFile="$SCRATCH/cp-186.txt"
mvn -B -q -f "$REPO/java/pom.xml" dependency:build-classpath \
  -Dmdep.outputFile="$SCRATCH/cp-187.txt"
for v in 186 187; do
  CP="$REPO/java/target/classes:$(cat "$SCRATCH/cp-$v.txt")"
  mkdir -p "$SCRATCH/jp-$v"
  javac -nowarn -cp "$CP" -d "$SCRATCH/jp-$v" "$E/JProbe.java"
  java -Duser.timezone=Etc/UTC -cp "$SCRATCH/jp-$v:$CP" JProbe "$E" \
    > "$SCRATCH/java-$v.txt"
done
cmp "$SCRATCH/java-186.txt" "$E/java-1.86.txt"
cmp "$SCRATCH/java-187.txt" "$E/java-1.87.txt"
```

All three files came out again byte for byte on 2026-12-18, after that
day's refresh of the built-in list, with Rust 1.100.1 and OpenJDK
21.0.13. Java's rows did not move under `-Duser.timezone=Asia/Tokyo`.

## What cannot be rerun

The review minted the lists in a temporary Rust test built on
`rust/tests/common/pki.rs`, which writes a list field by field and signs
it. The review kept neither that test nor the PKI's private keys. The 30
files can be read again and cannot be minted again from this folder;
`openssl asn1parse -inform DER -in <file>` shows what each one holds.
