# Merging main into the revocation branch: what neither side showed alone

Measured 2026-12-18 on Linux x86_64 in one shared 4-core container, with
OpenJDK 21.0.13, Node 22.23.5, bcprov 1.86 and 1.87, at the merge of
`main` (9d8a779f) into the revocation branch (8c1de982): commit 5e3b8227.
The probes and their output are in the folder of this name.

## Question

The merge had two textual conflicts. `main` had also moved 298 commits:
Rust 1.99.1 to 1.100.1, OpenSSL 4.0.3 to 4.0.4, wit-bindgen 0.63.0 to
0.64.0, BouncyCastle 1.86 to 1.87 with 1.86 kept as the tested floor.
What changes only when the two sides are put together?

## The shared cases

`merge-cases.mjs` splits each of the three versions of
`fixtures/cases.json` into its fixture and case entries and joins them
again: `main`'s 455 cases and 431 fixtures in `main`'s order and text,
then the branch's 137 cases and 78 fixtures. 592 cases over 509
fixtures. The branch changed no value of a case that existed at the
merge base, only the spelling of non-ASCII characters (`\u` escapes),
and `main`'s four new cases are ASCII.

All 592 pass in the core (`cargo test`, and the module through
`tools/wasm-trap-host.mjs`) and in Java under BouncyCastle 1.87 and
1.86. `RevocationFixtures`, run under either release, writes the 76
files of `fixtures/generated-0.7/revocation/` again byte for byte.

## Linear memory: one page

`node/test/abi.test.js` asserted that an input of 4 MiB, handed over
whole, grows a fresh instance by at least 4 MiB. From `coremem.mjs`, the
size after instantiation, after `init` with the default configuration,
and the growth for the two inputs, in 64 KiB pages:

| Module | Bytes | Instantiated | After `init` | Cap plus one | 4 MiB |
|---|---|---|---|---|---|
| Release 0.13.0 (`go/internal/wasm/aprv.wasm`) | 2,855,577 | 27 | 31 | 48 | 64 |
| `main` at 9d8a779f | 2,869,483 | 27 | 31 | 48 | 64 |
| The branch at 8c1de982, its own toolchain | 2,994,746 | 27 | 33 | 48 | 64 |
| The merge | 3,010,257 | 28 | 34 | 47 | **63** |

The merged module starts one page larger and `init` leaves more than a
page free at the top of its heap, so the 4 MiB input needs 63 new pages
and the assertion fails. Both inputs still answer `TOO_LARGE`. The test
now compares the two growths (16 pages apart in every row), which is
what it was written to show: the facade hands over the capped copy.

It holds for these four builds. Another allocator state could move
either growth by a page, which the comparison allows for.

## A list time that BouncyCastle 1.87 does not read

BouncyCastle 1.87 refuses, as it reads a UTCTime or GeneralizedTime, a
day its month does not have; 1.86 rolled it into the next month
(`TimeProbe.java`). Both refuse a month, hour, minute or second out of
range. Java's `RevocationList` decodes a whole list with
`ASN1Primitive.fromByteArray` before it reads any field.

`feb-30-lists.java.txt` adds three lists to the test PKI, each signed by
the accepted issuer, with 30 February in one time. From `ListProbe.java`
and `corelists.mjs`, the configuration and the verdict of the test JWS,
whose leaf the third list revokes:

| 30 February in | Core | Java, 1.86 | Java, 1.87 |
|---|---|---|---|
| `thisUpdate` | refused | builds, the list held (2 March) | refused |
| `nextUpdate` | builds, the list ignored, `revocationValidUntil` null | builds, the list held until 2027-03-02 | refused |
| a `revocationDate` | builds, `CERTIFICATE_REVOKED` | builds, `CERTIFICATE_REVOKED` | refused |

The core answers the same before and after the merge. Java moved with
the pin: on 1.87 it refuses to build a `Verifier` around two lists the
core builds with. No shared case holds such a list, and
docs/design/revocation.md §4 names neither an unreadable `nextUpdate`
nor an unreadable `revocationDate`. Only an issuer the configuration
accepts can sign one. Apple's four lists as downloaded on 2026-12-18
carry no such date: the core and Java, under both releases, build around
them and state the same `revocationValidUntil`, 2026-12-31T20:46:18Z
(`AppleListsProbe.java`, `coreapple.mjs`). DECISIONS.md R47 listed this
as open until the wider result below.

Not measured by these probes: a month of 13 and the other values both
releases refuse. `rawTime` in the generator reads its text with
BouncyCastle, so the scratch copy cannot write them. By `TimeProbe.java`
Java refuses such a list under either release, as it does the
30 February ones under 1.87. The next section measures them.

## Thirty list shapes

A review of the pull request the same day asked the wider question: which
signed lists do the two implementations answer differently, under either
BouncyCastle release? It minted 30 lists from the Rust test PKI, each the
same control list with one time, reason code or length out of the
ordinary, and ran each through the core (`core_probe.rs`) and through
Java (`JProbe.java`). Each probe builds a configuration around one list
and verifies a receipt whose signer the list names. The lists, the three
output files and all 30 rows are in `list-shapes/`. Twenty-one rows are
the same in the core and under both releases. Nine differ:

| Row | The list's odd field | Core | Java, 1.86 | Java, 1.87 |
|---|---|---|---|---|
| 02 | `revocationDate`, month 13 | held, revoked | refused | refused |
| 03 | `revocationDate`, 30 February | held, revoked | held, revoked | refused |
| 04 | `nextUpdate`, month 13 | ignored, ok | refused | refused |
| 05 | `nextUpdate` `20270101000000.0` | ignored, ok | held, revoked | held, revoked |
| 09 | `nextUpdate`, thirteen letters | ignored, ok | refused | refused |
| 19 | `revokedCertificates`, indefinite length | held, revoked | refused | refused |
| 21 | `nextUpdate` `20270101000000Q` | ignored, ok | refused | refused |
| 22 | `revocationDate`, thirteen letters | held, revoked | refused | refused |
| 30 | `nextUpdate`, 29 February 2027 | ignored, ok | held, revoked | refused |

"Refused" means the configuration does not build. "Ignored" means it
builds, states no `revocationValidUntil` and the receipt verifies.

The 30 February finding above is one case of something older than the
1.87 pin. Under 1.86, the tested floor, Java already refuses six lists
the core builds with (rows 02, 04, 09, 19, 21, 22). The difference also
runs the other way, and there the verdict changes. Row 05's `nextUpdate`
has a fraction and no zone. OpenSSL does not read it, so the core
ignores the list and the listed certificate verifies; BouncyCastle reads
it, so Java holds the list and answers `CERTIFICATE_REVOKED`. Under 1.86
row 30 does the same, because that release rolls 29 February 2027 into
1 March. Row 19 is a third kind: a BER indefinite length inside the
list, which OpenSSL reads and Java refuses.

Two rows that agree show how far docs/design/revocation.md §4's "without
seconds or without a zone" reaches. Row 08's `thisUpdate` is the UTCTime
`2611040000+0000`, with no seconds, and both implementations build with
it. Both enforce the sentence through the length floors alone (13 octets
for a UTCTime, 15 for a GeneralizedTime), and row 05 has no zone and is
refused by neither.

Every row needs a list signed by a configured root or an accepted
issuer. Apple's four lists hold none of these shapes: the probes above
build around them, and `tools/refresh-apple-revocations.mjs`, which
refuses a time outside the RFC 5280 form and an indefinite length, read
all four on 2026-12-18.

The owner decided the same day to leave both implementations as they are
for 0.14.0 and to record the divergence (DECISIONS.md R47); ROADMAP.md
holds the rule that would close it.

All three output files came out again byte for byte from the committed
lists, after that day's refresh of the built-in list, with Rust 1.100.1
and OpenJDK 21.0.13. The lists themselves cannot be minted again: the
review kept neither the test that wrote them nor the PKI's keys
(`list-shapes/README.md`). Not measured: a JWS in place of the receipt,
and the same shapes on a root's list, where they decide whether an
issuer is accepted.
