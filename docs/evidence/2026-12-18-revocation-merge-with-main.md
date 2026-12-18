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
(`AppleListsProbe.java`, `coreapple.mjs`). Not decided: DECISIONS.md R47
lists it as open.

Not measured: a month of 13 and the other values both releases refuse.
`rawTime` in the generator reads its text with BouncyCastle, so the
scratch copy cannot write them. By `TimeProbe.java` Java refuses such a
list under either release, as it does the 30 February ones under 1.87.
