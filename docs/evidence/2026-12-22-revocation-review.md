# An independent review of the revocation branch

Date: 2026-12-22. Reviewed: #535 at 572439d7, before it merges and ships
in 0.14.0. Tools: Rust 1.100.1, BouncyCastle 1.87, valgrind. Probes:
[2026-12-22-revocation-review/](2026-12-22-revocation-review/).

Question: does anything in the change have to be fixed before the
release?

Nothing found lets a revoked certificate through, or refuses a genuine
Apple payload, under the default configuration or with Apple's lists.
Four findings were worth acting on before the release, and all four are
in the commits that came with this note.

## Acted on

1. **Java read an unsigned list in quadratic time.** It counted a
   repeated CRL Number or reasonCode once per repeat, before any
   signature check. Now it counts once per extension list.

   | Repeats in one list | Before | After | Core |
   |---|---|---|---|
   | 20,000 reasonCode | 1.3 s | 0.11 s | 14 ms |
   | 60,000 reasonCode | 9.7 s | 0.16 s | 48 ms |
   | 60,000 CRL Number | 12.2 s | 0.28 s | not separated |
   | 87,331 reasonCode (1,048,365 bytes) | 23.9 s | 0.45 s | not run |

   The "after" column is `lists-probe-after.txt`.
   `RevocationTest.aRepeatedExtensionIsReadInLinearTime` fails on the old
   code at its 10-second limit.
2. **Node's `createConfig` dropped an option it did not know.** A
   misspelled `distrust` or `revocationLists` built a verifier that
   revoked nothing and said nothing. It is a `TypeError` now.
3. **`distrust` accepts any 64 hex digits as an issuer id, and no
   document said how to get one.** revocation.md §2 has the ids of
   Apple's three roots and WWDR G1 to G6, and a command for any other CA.
4. **An unrecorded difference between the core and Java.** Below; now in
   DECISIONS.md R47 and ROADMAP.md.

The watch also runs daily instead of weekly, and fails on a list past its
`nextUpdate`: WWDR G6's list drops expired certificates, so an entry that
appears and expires between two weekly runs would never be seen.

## The order of the bag decides, in the core

A receipt carries two intermediates with one subject and one key and
different serials, A and B, and the root's list revokes A.

| Bag | Core | Java |
|---|---|---|
| A, B | `CERTIFICATE_REVOKED` | `CERTIFICATE_REVOKED` |
| B, A | ok | `CERTIFICATE_REVOKED` |
| A | `CERTIFICATE_REVOKED` | `CERTIFICATE_REVOKED` |
| B | ok | ok |

Neither implementation tries another path after a revoked one. The core
takes the first sibling in the bag and Java took A in both orders. No
Apple certificate is known to be in this position. "B alone verifies" is
what revoking by serial means and is not a miss.

## Lists mutated at one or two bytes

6,000 re-signed mutations of one TBSCertList, each read by the core and
by Java (`fuzz_differential`, `ListsFuzz.java`): 751 differ, and in every
one the core builds and Java refuses the configuration. Three are a tag
`0x10` (a SEQUENCE without the constructed bit); the others are time
fields, the kind R47 already records. A `signatureAlgorithm` outside the
signed part, written with a long-form length, is one more list the core
holds and Java refuses.

300,000 unsigned mutations in the core: no crash, none accepted.
valgrind over the probes and over `rust/tests/revocation.rs`: no errors,
no definite or indirect leaks.

## Not covered

- The built module and the wrappers at run time, apart from Node's
  configuration; Swift, .NET and `java-wasm` engine code; the C ABI; Java
  8; BouncyCastle 1.86.
- No fuzz target reaches the list parser yet (ROADMAP.md).
- The script that wrote the eleven `h-*` lists and `b-dos-reason-max` was
  not kept; `lists-probe-after.txt` names what each one repeats.
