# Decisions for the Rust-core migration

Each record gives its status with a date, the options, the evidence and
the decision. Status is one of:

- **Accepted**: the owner decided it, or accepted the recommendation.
- **Superseded**: a later record replaced it; the record says which, and
  keeps one paragraph of history.

Every record is settled as of 2026-09-29. The owner's brief of
2026-09-28 rewrote the plan on the Wasm-first basis (R22) and settled the
last open questions (R23 to R33); on 2026-09-29 the owner reopened the
export ABI and chose the canonical ABI after two spike rounds (R23), and
adopted the standards of R34. Phase 7 moves the outcomes into PLAN.md as
D17 onward and marks D16 superseded for the eight non-Java ports. After
0.8.0 merged into `main`, the owner's decisions of 2026-09-29 and
2026-09-30 added R35 to R37 and amended R5, R19, R20, R23 and R30, the
owner's decisions of 2026-10-01 added R38 to R41 and rows to R20, and
those of 2026-10-02 amended R17, R25, R31, R34, R39, R40 and R41 and
added R42 and R43 (recorded 2026-10-03);
on 2026-10-03 the owner amended R17 again, reversing its 2026-10-02
client change, and amended R41 for .NET's `Config`; on 2026-10-04 the
owner amended R41 for Go's, Swift's and Node's `Config`, and R23 for the
form of `init`'s configuration (Q30); on 2026-10-06 the owner's
decision Q70 added R44, and the owner added R45 (Q71); on 2026-11-02
the owner added R46 (ABI 0.2.0), which amends R23 and R24; on
2026-11-04 R23 and R31 were amended to record `aprv-server`'s pool
default (OD-15); on 2026-11-05 the owner added R47 (certificate
revocation, released with 0.14.0).

The evidence is the 23 notes of 2026-09-25 to 2026-09-29 under
[../evidence/](../evidence/), plus the 2026-09-30 note on the upstream
`vendored-4` feature ([vendored-4][vendored4]) and the 2026-10-01
notes on time-zone crates ([Pacific time-zone crates][pactz]) and on
the JSON reader ([serde_json][jsonserde]). Links use
the short names defined at the end of this file. Rejected alternatives
are in one table at the end, each with its measured reason and its note.

---

## R1. One Rust implementation under eight languages, one Java beside it

**Status: accepted** (owner's brief of 2026-09-25; amended 2026-09-28:
the Java implementation stays, R25 and R33).

Nine hand-written implementations repeat one security algorithm today
(INVENTORY.md). In 0.8.0 the Rust core is the only implementation behind
npm, the Go module, PyPI, SwiftPM, RubyGems, NuGet, Packagist and the
`-wasm` Maven artifact, and it rests on OpenSSL for the generic ASN.1,
CMS, X.509 and signature work (R21). The 0.7 Java implementation over
BouncyCastle stays as a second, independent, maintained implementation:
the main Maven artifact and the live differential oracle (R33).

PLAN.md D16 (hand-written readers per port, each on its ecosystem's
crypto) is superseded for the eight non-Java ports.

**Trade-off accepted: monoculture.** A bug in the Rust core or in OpenSSL
reaches every Wasm-hosted package at once. The maintained Java
implementation, run against the core on every change, is the check
(R33).

---

## R2. Binding toolset

**Status: superseded by R22 on 2026-09-28.**

Final state: no binding generator. Each language runs `aprv.wasm` in a
Wasm runtime it already has, or reaches it through `aprv-server`; the C
ABI with cbindgen stays for everything else (R22).

History: on 2026-09-25 the owner chose UniFFI for Swift, Python and a
Kotlin-over-JNA Java artifact, one plain `aprv.wasm` for JavaScript and
Go, and the C ABI for the rest. On 2026-09-26 Endive took the Java 11+
artifact. The 2026-09-28 brief moved every language onto `aprv.wasm`.
UniFFI, JNA and the other generators are in the rejected table.

---

## R3. Where binding annotations live

**Status: accepted** (recommended 2026-09-25; final form 2026-09-28).

Option C, one generator-free `aprv-surface` crate, holds. Since R22 no
adapter annotates it: the ABI crate and the C ABI call it as plain Rust.
The options A (annotate core types) and B (a mirror per adapter) stay
rejected for the reasons first given: A couples the reviewed core to a
generator, B converts dates, bytes and ids once per adapter.

---

## R4. npm on Node

**Status: accepted** (option C on 2026-09-25; the speed trigger dropped on
2026-09-26; napi-rs rejected on 2026-09-28).

- **Decision:** the plain `aprv.wasm` with a hand-written façade, zero
  runtime dependencies, one package for every JS runtime. No native addon.
- **Evidence:** through ABI v1 on Node 22, 1,343 µs per g5 receipt and
  4,819 µs per JWS ([ABI v1][abi]), against 683 and 732 µs for the 0.6
  `node:crypto` build ([rust-core spikes][spikes], timings; different
  runs, so the ratio is rough).
- **Why no napi-rs:** it would run the core and OpenSSL as native code
  inside the Node process (class E, R32) and add per-platform packages.
  The 2026-09-26 record kept it as a trigger on a user's throughput
  report; the 2026-09-28 brief rejects it. Throughput beyond one Node
  process comes from more processes, or from `aprv-server`.

**Performance guideline (owner, 2026-09-26), for every host.** What
matters is throughput that scales across cores and instances. About 10
verifications per second per core is the floor, 40 to 50 comfortable. The
floor is a guideline, not a gate: a host below it is discussed with the
owner. Every measured host clears it (README.md).

---

## R5. JS runtimes that cannot run WebAssembly

**Status: accepted** (owner, 2026-09-25): drop Fastly Compute JS and
Akamai EdgeWorkers. Amended 2026-09-30: the list of unsupported runtimes
grows, below.

Fastly's JavaScript runtime builds SpiderMonkey without a JIT and
documents no `WebAssembly` object; Akamai lists WebAssembly as removed
([rust-core spikes][spikes], "Findings from outside the container").
Keeping them would mean a second implementation (R1). The npm README and
SUPPORT-MATRIX drop both, the `node-runtimes-fastly` job goes, and the
CHANGELOG marks it breaking. A Fastly user who writes Rust can depend on
the core crate.

**2026-09-30 (owner).** SUPPORT-MATRIX.md also lists LLRT, CloudFront
Functions, Hermes, GraalJS and Nashorn as unsupported, each with its
reason: no WebAssembly, or an embedded engine without the APIs the npm
package loads the module with. Nobody measured them; the reasons come
from each runtime's documented feature set. The rule stays the same: no
second implementation for a runtime that cannot run the module.

---

## R6. Go

**Status: accepted** (owner, 2026-09-25: wazero, plus an opt-in cgo path
on request).

- **Decision:** the Go module embeds `aprv.wasm` and runs it with wazero,
  cgo-free (ARCHITECTURE.md §7.3). An opt-in `-tags aprv_native` build
  over the C ABI is built only when a user asks for it; it is class E, the
  user's choice (R32).
- **Evidence:** the CMS module answered 1,179 of 1,179 rows on wazero
  1.12.0 ([CMS everywhere §2][cms]). An OpenSSL module took 2,495 µs per
  receipt and 8,110 µs per JWS there on the PKCS7 path
  ([substrate bake-off §13][substrate]). BENCHMARKS.md records 207 µs per
  receipt for the hand-written Go port.
- **Rejected options,** kept from 2026-09-25: cgo with committed static
  libraries (loses `CGO_ENABLED=0` and `FROM scratch`); keeping the Go
  port (breaks R1); deprecating the module.

---

## R7. Swift on Linux

**Status: superseded by R30 on 2026-09-28.**

Final state: Swift runs `aprv.wasm` through WasmKit on Linux and on Apple
platforms, with the floors Swift 6.3, macOS 15 and iOS 18 (R30). No
prebuilt Rust library, no SE-0482 artifact bundle, no XCFramework.

History: on 2026-09-25 the owner raised the floor to Swift 6.2 so that
SwiftPM could link a prebuilt UniFFI static library on Linux (SE-0482);
the spike ran on 6.2.4 and 6.4 ([rust-core spikes][spikes] row 14). R22
made the static library unnecessary.

---

## R8. What independent checking survives the migration

**Status: superseded by R33 on 2026-09-28.**

History: on 2026-09-25 the owner chose a test-only Java oracle; on
2026-09-26 the owner revised it to the published 0.7.x jar, pinned by
version and checksum, with no Java verifier source kept in the
repository. R33 keeps the Java implementation maintained instead, so the
oracle follows every intended change. "A frozen jar as the only oracle"
is in the rejected table.

---

## R9. Ruby, PHP and .NET

**Status: superseded on 2026-09-28** by R22 (Ruby and .NET hosts) and R29
(PHP).

Final state: the three packages stay, as thin wrappers: Ruby over the
`wasmtime` gem, .NET over the `Wasmtime` NuGet package, PHP over
`aprv-server`. Their hand-written verifiers are deleted in Phase 7. They
reach their registries once the owner's bootstrap steps are done
(BOOTSTRAP.md); none has been published yet (INVENTORY.md).

History: on 2026-09-25 the brief said "unpublished → remove", and the plan
deleted the three ports after Phase 1. The Wasm hosts made keeping them
cheap: each passed the corpus and the ABI tests ([Ruby][ruby],
[.NET][dotnet], [aprv-server §7][server]).

---

## R10. Clock source on Wasm

**Status: superseded by R24 on 2026-09-28.**

Final state: the module has no clock import; `now_ms` arrives with every
verify call (R24).

History: the 58 `wasm32-unknown-unknown` rows that trapped were exactly
the rows that read the missing clock ([wasm bake-off §4][wasmbake]). The
2026-09-25 record chose a `js-sys` feature, then an installable hook; the
2026-09-26 record chose the `aprv.clock_now_ms` import (option E).
Option C of that record, "take `now` as a parameter", was rejected then
because a caller could move the validity instant; R24 takes `now_ms`
from the wrapper's own `Config` clock, which is the 0.7 contract, and
still offers no public per-call time.

---

## R11. Crypto dependencies and speed

**Status: superseded by R21 on 2026-09-26.** OpenSSL does the signature
arithmetic; the RustCrypto crates, the `std`-feature work and the Marvin
advisory ignore leave with `crypto.rs`.

---

## R12. Native artifacts: targets and trust

**Status: superseded on 2026-09-28** by R22, R26 and R31.

Final state: the core ships as one `aprv.wasm`. The only native
artifacts of this project are the `aprv-server` binaries: static musl for
Linux x86_64 and aarch64, and macOS and Windows builds for x86_64 and
arm64 on GitHub Releases (R31), two of them also as Maven classifier jars
(R26). OpenSSL is compiled once, for `wasm32-wasip1`; a native OpenSSL
build remains only for the C ABI, which ships as source, and for tests.
The native runtimes underneath (wasmtime-py, the wasmtime gem, Wasmtime
.NET) are their projects' artifacts, not ours (SUPPORT-MATRIX.md).

History: on 2026-09-25 and 2026-09-26 the owner accepted 26 C ABI
archives, 19 Python wheels, nine natives in a Java 8 jar and Java 8
libraries on GitHub Releases, under a three-part rule (stable Rust
builds it, CI can test it, someone runs it). The platform research of
that record (Temurin, Alpine, JNA, PyPI tags) stays in the evidence
([rust-core spikes][spikes]).

**Kept from R12:** every artifact gets a SHA-256 and a build-provenance
attestation; release builds pin the toolchain and remap paths; every
package that carries `aprv.wasm` or a server binary ships OpenSSL's
Apache-2.0 licence and NOTICE and the texts of wasi-libc and Rust std
([wasm bake-off §16][wasmbake]); none is copyleft; the library stays MIT.

---

## R13. How much of today's API survives

**Status: superseded by R18 on 2026-09-25**, and the question itself by
0.7: the 0.7 API is the surface for every package (SURFACE.md).

---

## R14. Generated and built outputs: committed or built

**Status: accepted** (recommended 2026-09-25; revised 2026-09-28).

| Output | Committed? | Why |
|---|---|---|
| C header | yes, as today | Consumers read it from the repository; CI regenerates and diffs it |
| `aprv.wasm` in `go/` | yes | The Go module is the git tree at a tag; CI rebuilds it and compares the SHA-256 |
| `aprv.wasm` in the Swift package | yes | SwiftPM builds from git with no build step; same check as Go |
| `aprv.wasm` in npm, PyPI, RubyGems, NuGet | no | Each release job takes the one file the release built, and checks its hash |
| Endive's generated classes | no | The Maven build compiles them from the release's `aprv.wasm` with the pinned plugin |
| `aprv-server`'s `.cwasm` | no | Built per target inside the server's release build |
| Wrapper façades and type declarations | yes, as source | Hand-written; nothing generates them |

Every toolchain is pinned in one place. Bumps of the OpenSSL crates,
wasi-sdk, `wasmtime` (the server), Endive, wazero, WasmKit and the
runtime floors of wasmtime-py, the wasmtime gem and Wasmtime .NET must
pass the full cross-host run before merging.

---

## R15. Order of migration

**Status: superseded on 2026-09-28** by MIGRATION.md's seven phases: the
core, `aprv-server`, the Java `-wasm` artifact, Node and Go, then Python,
Swift, Ruby and .NET, then PHP, then the deletions and 0.8.0. History:
the 2026-09-25 order was Python, Java, npm, Swift, Go.

---

## R16. aprv-surface is generator-neutral

**Status: accepted** (owner, 2026-09-25).

`aprv-surface` depends on the core only and names no binding generator,
runtime or wire format. Since 2026-09-28 it models the 0.7 API exactly,
and no generator exists anywhere in the target. SURFACE.md holds the
contract and its enforcement.

---

## R17. The sidecar: a verifyReceipt server

**Status: accepted** (owner, 2026-09-25: both a product and a Java mode);
carried by R25 and R31 since 2026-09-28.

`aprv-server` is a product of its own (a binary, a Docker image, a
one-shot CLI) and the engine of the Java 8 `-wasm` artifact and of PHP.
It runs the released `aprv.wasm` and adds no verification logic.

**Image registries (owner, 2026-09-25):** GitHub Container Registry, and
Docker Hub once the owner creates its namespace and access token
(BOOTSTRAP.md). GHCR publishes from `release.yml` with the workflow
token.

**Constraints kept from the 2026-09-25 spike:** the Java client sends each
request in one write with `TCP_NODELAY`, because `HttpURLConnection` costs
about 1.5 ms extra per POST; a `noexec` directory blocks an extracted
binary, so `url` and `executable` sources exist; the server binds
`127.0.0.1` and exits when its parent's stdin closes
([rust-core spikes][spikes], "Sidecar"). Executing from memory is in the
rejected table.

**Amended 2026-10-02 and 2026-10-03 (owner): the server engine's HTTP
client.** On 2026-10-02 (Q17) the owner replaced the hand-written
client, `HttpConn`, with the JDK's `HttpURLConnection`: a buffered body,
`Proxy.NO_PROXY`, a pinned TLS socket factory and host name verifier,
and framed bodies only ([HttpURLConnection][huc]). On 2026-10-03, before
that change merged, the owner reversed it on the same pull request, so
no release carried it. The reasons:

- The JDK client brings JVM-wide state the engine cannot switch off. On
  Java 8, where the server engine is the default, a 401 `Basic`
  challenge is answered with the default `Authenticator`'s credentials:
  20 connections an attempt, 19 of them with `Authorization`, 60 sends
  in a call. Java 8 has no per-connection `Authenticator` to stop it.
  A SOCKS proxy from a `ProxySelector` or `socksProxyHost` still carried
  the connection on Java 8, and on JDK 21 for `https`.
- The JDK resends a POST inside each of the engine's attempts. A server
  that closes before the status line got the request 6 times where the
  engine means 3, and one call could open 9 connections.
- The swap added 8 lines net, where its aim was less hand-written code.

The comparison that followed ran `HttpConn`, Apache HttpClient 5.6.4 and
`java.net.http` against the same misbehaving servers and JVM-wide
settings ([HTTP client options][httpopt]). It found six gaps in
`HttpConn`'s own lines. Once they are closed, no JVM-wide proxy, default
TLS context, `Authenticator` or logging setting reaches the engine. Some
JVM-wide state still does: the security provider order
(`SSLContext.getInstance("TLS")` takes the first provider that offers
it), the `jdk.tls.*` properties, `ssl.TrustManagerFactory.algorithm`, a
factory passed to `Socket.setSocketImplFactory`, and the
`javax.net.ssl.trustStore` properties, through which a caller chooses
the roots. The engine keeps `HttpConn`, hardened:

- The socket is opened with `Proxy.NO_PROXY`, so no `ProxySelector` or
  `socksProxyHost` routes it.
- A response is framed by one `Content-Length` of digits, at most
  64 MiB, or by a `Transfer-Encoding` of exactly `chunked`, once. Both
  together, any other coding, a second length, and whitespace before a
  header's colon or at a line's start are refused (RFC 9112 §5.1, §6.3).
  A chunk size is hex digits only, and a line that does not end in CRLF
  is refused (§2.2, §7.1).
- TLS comes from an `SSLContext` built for each connection over the
  JVM's default trust managers: `javax.net.ssl.trustStore` with its type
  and password, else the JDK's `lib/security/jssecacerts`, else its
  `lib/security/cacerts`. `SSLContext.setDefault` and the
  `ssl.SocketFactory.provider` security property do not reach it, so
  other code that installs a trust-all default cannot make the engine
  accept a forged server. The host name is checked inside the handshake
  (endpoint identification `HTTPS`), so a server with the wrong name
  reads no byte of the request. The cost: a private CA trusted only in
  code (a context passed to `setDefault`, with no trust store file) is
  not followed, and no client certificate from `javax.net.ssl.keyStore`
  is sent. A caller who needs either would need a `ServerSource.url`
  overload that takes an `SSLContext`, which does not exist. The owner
  may still choose to follow `setDefault` instead; that change is a
  commit of its own on the pull request. The context is not cached, so
  a change to `javax.net.ssl.trustStore` reaches the next connection
  (the tests rely on that). Building one costs at most about 0.05 ms
  warm and 1.2 ms on first use on JDK 21, and a new pooled connection
  cannot resume an earlier one's TLS session, so each pays a full
  handshake.
- The `Host` header puts an IPv6 literal in brackets and leaves out its
  zone id (RFC 9112 §3.2, RFC 6874 §4).

What `HttpConn` already did right stays: one write per request with
`TCP_NODELAY`, no `Authenticator`, no redirect, no resend inside an
attempt, no content decoding, no logging, a body framed by neither
length nor chunks refused, and an over-cap length refused from the
headers. Two limits stay open, as for every client compared: nothing
bounds a call's total time, so a body that arrives a byte at a time
under the 60 s read timeout is waited for; and a declared length is
allocated (up to 64 MiB) before its first byte arrives.
`ServerHttpTest` checks each framing, proxy and TLS property against
servers that misbehave on purpose, and `HttpConnTest` checks the `Host`
header, on JDK 21 and Java 8. With the hardening reverted, the six tests
for the gaps the comparison found fail, and so do the tests for the
checks added after it.

---

## R18. The Java binding

**Status: superseded by R25 on 2026-09-28.**

History: on 2026-09-25 the owner chose UniFFI's Kotlin over JNA behind a
thin Java façade on the Java 8 floor; on 2026-09-26 the owner split Java
into a Java 11+ artifact on Endive and a Java 8 `-java8` artifact on
UniFFI and JNA with nine natives. The Endive half survives as one engine
of the `-wasm` artifact. The measured costs of the JNA path (a Cleaner
thread and two native copies leaked per Tomcat redeploy, JNA 5.17.0 and
5.19.1) are in the rejected table.

---

## R19. Versions and the crates.io debut

**Status: accepted** (owner, 2026-09-25; restated 2026-09-28).

- 0.7.0 shipped from `main` on 2026-09-28 (tags `v0.7.0` and `go/v0.7.0`)
  and is merged into `rust-core`. It is not part of the
  migration.
- Every package moves to the Rust core in one release, **0.8.0**, under
  the 0.7 API. The phases run one after another with their gates, and
  none of them cuts a release of its own.
- The phases land on a long-lived `rust-core` integration branch. `main`
  keeps taking 0.7.x fixes and is merged into `rust-core` after each one;
  `rust-core` merges into `main` once, when every gate has passed.
- Everything stays 0.x; 1.0 is a separate decision.
- The first crates.io publish waits until something needs it.
- **crates.io after 0.8 (owner, 2026-09-30).** The core crate is not
  published to crates.io until an `openssl-sys` release can vendor
  OpenSSL 4. (This entry said it "stays at 0.7" there; corrected
  2026-11-03: no version of either crate was ever published.)
  The owner opened
  [rust-openssl#2692](https://github.com/rust-openssl/rust-openssl/pull/2692),
  an opt-in `vendored-4` feature that builds `openssl-src` 400.x and
  leaves `vendored` as it is. On the fork's CI the same seven jobs fail
  with and without the change, for reasons outside it, and all six new
  `vendored-4` legs pass ([vendored-4][vendored4]).
  **2026-12-25:** the condition is met by `openssl-sys` 0.9.119, whose
  `vendored` feature builds OpenSSL 4. The publish waits for the owner's
  decision alone (BOOTSTRAP.md).
- **Open item:** a release with the `-wasm` upload enabled deploys two
  artifactIds and two classifier jars to Maven Central. Whether Central's
  Usage Center counts that as one release event is unconfirmed; the owner
  checks after the first such deployment (BOOTSTRAP.md, "Maven Central";
  the upload is held until `APRV_PUBLISH_JAVA_WASM` is `true`, R41).

---

## R20. Apple compatibility, the algorithm policy, and recorded divergences

**Status: accepted** (owner, 2026-09-26; restated 2026-09-28; the rule
amended 2026-09-30; Java's nesting bound and the core's JSON bounds,
2026-10-01; Java's JSON bounds, 2026-10-05; the core's header walk,
Java's parse before trust, four standard-allowed shapes and a critical
cRLDistributionPoints, 2026-10-06; the core's panic mapping, 2026-11-01).

- **The goal:** Apple compatibility and failing closed. `fixtures/cases.json`
  schema v2, 428 cases at 0.11.0, is the contract. The Java implementation is a
  reference that is itself held to that contract (R33).
- **Algorithm policy:** accept any signer and chain signature algorithm
  the pinned Apple chain vouches for. With OpenSSL's CMS API the core
  answers as Java does on 22 of 22 algorithm rows
  ([follow-up §3.2][followup]).
- **Shapes refused by design that Apple's own library refuses too**
  (owner, 2026-10-14, Q170; [the vendor review](../evidence/2026-10-14-java-vendor-review.md)
  and [its follow-up](../evidence/2026-10-14-java-vendor-followup.md)):
  a JWS whose `x5c` is not exactly three entries, a JWS `alg` other than
  ES256, and a receipt leaf whose issuer name is encoded in a string
  type other than the issuing CA's subject (BMPString or TeletexString
  against PrintableString: `X500Principal.equals` compares them unequal
  where BouncyCastle's `X500Name` would not). The RFCs allow all three
  and BouncyCastle 1.86 validates them, but Apple's App Store Server
  Library (Java `ChainVerifier` and `SignedDataVerifier`, read
  2026-10-14) refuses each: `EXPECTED_CHAIN_LENGTH = 3`, any `alg` but
  `"ES256"`, and the JDK's `CertPathValidator("PKIX")`, which chains
  names with `X500Principal.equals`. A shape Apple's own verifier
  refuses is not one Apple can ship, so Java does not widen for them;
  when Apple's library changes, this library changes with it
  (ROADMAP.md, "Later / hardening").
- **The rule** (amended by the owner on 2026-09-30): divergences between
  the core and the Java implementation are recorded. A divergence is fixed
  only when it changes an Apple-signed input's verdict or accepts
  something unsigned; that is a bug. Any other divergence makes its case
  port-defined (`oneOf` in `fixtures/cases.json`, listing both answers),
  and nobody writes code in either implementation to imitate the other.
  No prescan or other check is added only to match Java, and none is
  added to Java only to match the core.
- **The 2026-09-30 audit** classified four Java rules that lane J-align
  added on 2026-09-29 as imitation: the six-level cap on constructed
  strings (`Asn1Depth`, `ReceiptCore`, `ReceiptDecoder`), the ten-CRL
  cap, the rule that keeps a five-octet length raw, and the
  `ConstructedStrings` rewriter. Each exists only because OpenSSL refuses
  those BER encodings, on inputs Apple never emits: Apple's receipts and
  certificates are DER, with primitive strings, minimal lengths and no
  CRLs. That matches the OD-17 precedent (STATUS.md). Their removal, the
  eight cases that become port-defined, and the rewritten rows below land
  in their own pull request. The audit examined two core rules and kept
  them on their own grounds: `keyless_target_path` reports path problems
  at the depths `X509_verify_cert` would; `signature_names_digest` kept
  the 0.7 core's `INVALID_SIGNATURE` for a signatureAlgorithm whose hash
  differs from the digestAlgorithm, which is continuity and not a
  security boundary, and its case is already `oneOf`. The owner dropped
  that comparison from the core on 2026-10-05: the core now leaves the
  label to OpenSSL, as Java leaves it to BouncyCastle, which refuses a
  mismatch. OpenSSL checks the signature under the digestAlgorithm. For
  an RSA key it reads the signatureAlgorithm only to choose PKCS#1 v1.5
  or RSASSA-PSS, and compares a hash only in the PSS parameters; for an
  ECDSA key it does not read the signatureAlgorithm at all. An RSA
  PKCS#1 v1.5 signature binds its hash in the DigestInfo, so a relabelled
  one still fails; an ECDSA signature binds none, so one made over the
  digestAlgorithm's hash verifies whatever hash the label names.
  The core's own ten-CRL cap went the same day (owner, 2026-10-05).
  The envelope's value budget bounds how many CRLs there are: the most
  it lets through, 11,092 minimal ones, cost about 0.1 s and 10 MiB in
  the test profile. It does not bound the work inside one: `crl_cb`
  decodes each CRL's extensions eagerly (the AuthorityKeyIdentifier's
  GeneralNames, the issuing distribution point, each entry's
  certificateIssuer; `crypto/x509/x_crl.c:247-316`, 80-163), and an
  `extnValue` is one value to the walk. Only the receipt's size cap
  bounds that: one CRL whose AuthorityKeyIdentifier holds 1,000,000
  empty names (2 MB) costs about 0.6 s and 100 MiB. That is not new,
  since one CRL always fit under the cap (527 ms at 352f0d1), and an
  embedded certificate with a 2 MB subjectAltName costs the same: the
  core's `same_as` (`X509_cmp`) caches every bag certificate's
  extensions before any signature is checked ([redundant
  bounds][redundant]; THREAT-MODEL.md §3.7). Eleven CRLs now verify in
  the core, as in 0.7 and Java, and
  `receipt/reject-eleven-embedded-crls` moves from `MALFORMED` to `ok`
  within its `oneOf`.
  On 2026-10-05 the owner also replaced `keyless_target_path` with
  Java's order. A target a pinned anchor vouched for whose key OpenSSL
  cannot build is `INVALID_CERTIFICATE` before its path is built: the
  receipt signer once `authenticated_top_down` holds it
  (`ReceiptCore.verifySigner` checks `authenticated.contains` and then
  decodes the key), the JWS leaf right after the intermediate's signature over
  it (`JwsCore.authenticateTopDown`). A target nobody pinned vouched for
  is `UNTRUSTED_CHAIN` before its key is looked at, as before. The
  removed code was a hand-written half of `X509_verify_cert`, which
  stops on such a target in `X509_get_pubkey_parameters`
  (`crypto/x509/x509_vfy.c:264`, `2531-2535`) before it judges anything
  else. The answer moves only for a vouched-for keyless target that
  also has a validity, CA, critical-extension or marker defect: it is
  now the key's, as in Java. `receipt/reject-signer-on-an-unimplemented-curve`
  and `transaction/reject-x5c-unimplemented-curve` keep
  `INVALID_CERTIFICATE`, and `rust/tests` pins the new order on both
  paths with a signer and a leaf that lack their marker. Java's check
  caught only a key BouncyCastle throws on; for a key algorithm it does
  not know `getPublicKey()` returns `null`, and Java answered
  `UNTRUSTED_CHAIN` for such a signer, leaf or JWS intermediate until
  2026-10-11, when it began treating `null` as a key that does not
  decode (owner, Q99). The `unknown-key-*` cases pin each position:
  `INVALID_CERTIFICATE` for those three, and `UNTRUSTED_CHAIN` for a
  receipt intermediate, whose signer no pinned root then vouches for.
  One input moves the other way, failing closed either way: a custom
  anchor whose key OpenSSL cannot build, embedded as the receipt's
  signer, is vouched for without a signature check (an embedded copy of
  an anchor is the anchor), so the core now answers
  `INVALID_CERTIFICATE`; the core before and Java answer
  `UNTRUSTED_CHAIN`. No case pins it.
- **What stays different under OpenSSL,** measured against the 0.6 Java
  verifier: the CMS build answers as Java does on 1,028 of the 1,048 rows
  the C ABI can express ([ASN.1 payload §3][payload]). Of the other 20, one
  is an acceptance Java refuses, of a signature the key holder really made
  over signed attributes sent in non-DER order; none is a forgery or an
  acceptance of anything unsigned ([CMS everywhere §5][cms]). Two rows
  with 2,000- and 100,000-deep nesting inside unsigned attributes answer 9
  in Java and 0 in OpenSSL; not a bug (owner, 2026-09-26), since nothing
  returned or trusted comes from unsigned attributes.
- **How the plan checks:** Phase 1's differential campaign runs the
  corpus through the 0.7 Java implementation and the core; each
  difference gets a row here with its reason, and the rule above decides.
  The 2026-09-26 divergence table from the Native Image spike stays in git
  history; Phase 1 re-derives the list against 0.7.
- **New Apple fields** land in `unknownAttributes`, which the 0.7 rules
  keep raw. The private-receipt drift check (MIGRATION.md 1.9) reports
  new type numbers.
- **Recorded divergences from the core review** (2026-09-29,
  [core review fixes][corefix]). "0.7" is the Rust core before the
  migration; Java is the 0.7 Java implementation. Rows where all three now
  agree are in the note, not here.

  | Input | 0.7 | Java | Core | Why the core answers so | Case |
  |---|---|---|---|---|---|
  | eContent as an `OCTET STRING` of 7 or more constructed levels | ok | ok (port-defined 2026-09-30; BouncyCastle joins the chunks within its own nesting bound) | `MALFORMED` | OpenSSL decodes six (`ASN1_MAX_STRING_NEST`); changing it means patching OpenSSL. Substrate divergence, fails closed. Apple's receipts are DER and never chunk a string, and the chain is judged either way, so the case allows both (the rule OD-17 applied) | `receipt/reject-econtent-rechunked-into-7-constructed-levels` |
  | A payload attribute value of 7 or more constructed levels | ok | ok (port-defined 2026-09-30) | `UNREADABLE_PAYLOAD` | The same bound, under a verified signature. It holds wherever OpenSSL decodes a string: the value, the version field, a later field, the Xcode wrap (`UNREADABLE_PAYLOAD`), and an unsigned attribute value in the envelope (`MALFORMED`), all read by 0.7. Both cases allow ok | `receipt/unreadable-attribute-value-rechunked-into-7-constructed-levels`, `receipt/unreadable-double-wrap-rechunked-into-7-constructed-levels` |
  | More than 100,000 values in the envelope, or in one attribute SET | `MALFORMED` / `UNREADABLE_PAYLOAD` | ok | as 0.7 | 0.7's node budget, restored: without it a 3 MiB receipt cost 0.3 to 0.7 s before any signature. Inputs are 200 KB or more, so Rust tests pin it, not a shared case | `rust/tests/envelope_bounds.rs`, `receipt_payload.rs` unit tests |
  | A payload string whose length takes more than four octets | kept raw | read (port-defined 2026-09-30; BouncyCastle reads the length) | kept raw | The payload is DER; 0.7's header rules restored. Both verify, and the case pins only the raw octets, which both keep | `receipt/bundle-id-with-a-five-octet-length-is-kept-raw` |
  | A fourth attribute field that is, or holds, an invalid primitive (BOOLEAN of two octets, padded INTEGER, UTCTime under 13 or GeneralizedTime under 15 octets, a constructed INTEGER, a primitive SEQUENCE, an end-of-contents in a definite length) | ok | `UNREADABLE_PAYLOAD` | as Java | Not valid ASN.1 in BER either (X.690 8.1.5, 8.2, 8.3, 8.9.1; a time that short names no time). OpenSSL's `ANY` decoder refuses each as the field itself and keeps a SEQUENCE around it whole, so the header walk applies the same rules at every depth (round-2 review F3): the primitives OpenSSL checks, constructed BOOLEAN, INTEGER, NULL, OID and ENUMERATED, strings of seven levels, and each outermost constructed string handed to OpenSSL whole. The chunks inside a constructed string are joined unchecked, as `asn1_collect` joins them, and not judged one by one (round-3 review F2) | `receipt/unreadable-fourth-field-boolean-of-two-octets`, `receipt/unreadable-fourth-field-sequence-holding-a-padded-integer`, `receipt/unreadable-fourth-field-sequence-holding-{a-short-utctime,a-short-generalizedtime,a-constructed-integer,a-primitive-sequence,an-end-of-contents}` |
  | An invalid primitive inside an unsigned envelope value | ok | `MALFORMED` for a short UTCTime one SEQUENCE deep; others not measured | `MALFORMED` | As above, over the envelope | `receipt/reject-an-unsigned-value-sequence-holding-a-short-utctime`, `rust/tests/envelope_bounds.rs` |
  | A string of 7 or more constructed levels one SEQUENCE deep, in a fourth field or an unsigned envelope value | ok | ok (port-defined 2026-09-30) | `UNREADABLE_PAYLOAD` / `MALFORMED` | OpenSSL refuses the string as a value and keeps the SEQUENCE around it whole; the walk refuses it at every depth, so the verdict does not follow the depth. Fails closed, not Apple-signed; both cases allow both | `receipt/unreadable-fourth-field-sequence-holding-a-7-level-octet-string`, `receipt/reject-an-unsigned-value-sequence-holding-a-7-level-octet-string` |
  | An embedded certificate's outer signature `BIT STRING` in constructed form, two primitive chunks joined to the same signature (BER, outside the signed TBS) | not measured | `MALFORMED` (kept, lane J-align round 3) | ok | OpenSSL joins the chunks and verifies the same signature; the walk used to judge each chunk alone and answered by the signature's first octet (round-3 review F2). The chain is still signed under a pinned root. Java keeps `MALFORMED` on purpose: the second chunk has no initial octet of its own, so under X.690 8.6.4 the value is not a valid BER BIT STRING (it claims 150 unused bits). OpenSSL's `asn1_collect` joins the chunks' raw contents instead. The X.690 spelling of the same signature, each segment with its own initial octet, verifies in Java and is `UNTRUSTED_CHAIN` in the core ([Java round 3][javar3]) | `receipt/accept-a-certificate-whose-signature-bit-string-is-in-two-chunks` |
  | A constructed UTCTime of 13 joined octets one SEQUENCE deep in a fourth field (BER) | ok | `UNREADABLE_PAYLOAD` (port-defined 2026-09-30; BouncyCastle builds no constructed string other than a BIT STRING or an OCTET STRING) | ok | BER allows a constructed string; OpenSSL joins it and the walk agrees. Apple's receipts are DER, so the case allows both | `receipt/accept-fourth-field-sequence-holding-a-constructed-utctime` |
  | Signed content nested 33 deep, with SEQUENCEs or `[0]` context tags | `UNREADABLE_PAYLOAD` | ok (port-defined 2026-10-01; BouncyCastle's bound, 64 by default) | `UNREADABLE_PAYLOAD` | The core's depth bound is 32 (owner, 2026-09-27), counting constructed values of every class. Apple's receipts nest 9 deep, so the case allows both | `receipt/unreadable-signed-content-nested-33-deep`, `receipt/unreadable-signed-content-nested-33-deep-in-context-tags` |
  | An envelope nested 33 deep: in an unsigned attribute value (SEQUENCEs or `[0]` context tags), the digestAlgorithms parameters, a `crls` entry, an embedded certificate's parameters | `MALFORMED` | ok (port-defined 2026-10-01; BouncyCastle's bound, 64 by default) | `MALFORMED` | The same bound over the whole envelope, before any decode. None of these values is signed or Apple's, so the cases allow both | `receipt/reject-an-envelope-nested-33-deep`, `receipt/reject-an-envelope-nested-33-deep-in-context-tags`, `receipt/reject-digest-algorithm-parameters-nested-33-deep`, `receipt/reject-a-crls-entry-nested-33-deep`, `receipt/reject-an-embedded-certificate-with-parameters-nested-33-deep` |
  | A clock past 9999-12-31T23:59:59.999Z, or before -9999-01-02T01:59:59Z, at the endpoint | rendered, a five-digit year with no sign (`10000-01-01 00:00:00 Etc/GMT`) | rendered, with a `+` sign past 9999 (`uuuu`) | `{"status":21009}` (port-defined 2026-10-01) | Such a clock is broken, answered like one that panics; jiff's calendar ends at 9999 and every receipt date the grammar accepts renders (R38) | none: no case pins a clock out there; `rust/tests/endpoint.rs` |
  | A `Config` clock that throws, on a call that does not need the instant: input that fails its own checks, or a receipt or JWS that states a usable date | not measured | `INTERNAL_ERROR` on every `verifyReceipt` and `verifySignedData` call, and `{"status":21009}` on every endpoint call, whatever the input (recorded 2026-10-11): the clock is read once, before the input is looked at | the verdict the input earns: `MALFORMED` for undecodable input, `ok` for a receipt that carries a creation date, `INTERNAL_ERROR` only when the instant is needed. At the endpoint, 21009 only for a request that would otherwise answer status 0 | Java and the wrappers read the clock once per call (R24), so a host fault can never surface inside the guard that reports an unexpected exception on unverified input as `MALFORMED`. The crate reads it only when a verdict needs it (`rust/src/verifier.rs`, `receipt.rs`, `jws.rs`, `endpoint.rs`). A host fault, not an input verdict; nothing unsigned is accepted either way | none: no case injects a throwing clock; `VerifyReceiptEndpointTest.aClockThatThrowsAnswers21009` pins the Java side |
  | A panic inside the core, which is a bug in it (no known input reaches one); in Java, an unchecked exception from Jackson or BouncyCastle | not measured | `MALFORMED` before a signer is trusted (`VerificationException.unexpected`), `UNREADABLE_PAYLOAD` while the signed payload is decoded, `INTERNAL_ERROR` after | `INTERNAL_ERROR` wherever it happens, with a fixed message (owner, 2026-11-01); `aprv.wasm` traps on a panic, and every host already answered that as `INTERNAL_ERROR` | The core denies every panicking construct and OpenSSL reports hostile input as an error, so a panic is the library's fault and must raise the operator's alarm, never read as a client "deny". Java's catch also receives what BouncyCastle and Jackson throw on hostile input, a parser's refusal rather than a library bug; answering that `INTERNAL_ERROR` would let anyone raise 21009, so Java keeps its stages. Nothing unsigned is accepted either way | none: no case makes the core panic; `rust/src/verifier.rs` `a_panic_is_an_internal_error_wherever_it_happens` |
  | A receipt signer under a CA that is certified twice with one name and one key, once directly under a pinned root and once below five other CAs (a cross-certification or a same-key self-issued renewal) | not measured | ok, whether the copy under the root is valid at the instant or has expired (Q108 a, 2026-10-12). Earlier the same day Java refused some receipts of the valid-copy shape and every one of the expired-copy shape with "signer chain has 7 certificates, more than the maximum of 6": BouncyCastle's builder returns the seven-certificate path through the deep copy, and a post-build check refused it, by `HashSet` order when a short path also existed. The check was deleted: every certificate on that path is signed under a pinned root and validated by PKIX at the instant, so the length alone carried no security weight | ok when the copy under the root is valid: OpenSSL takes the first issuer valid at the instant with no backtracking, so the path built is the short one. When it has expired the only path is seven long, which the core refused until it dropped its own length bound (Q126 b, 2026-10-12); it is expected to build that path now, as it builds the plain path of seven, but no fixture of this shape measures it | Accepted by the owner (Q108 a): Java is the reference and is judged on its own. The core fails closed; Java accepts nothing unsigned, since an extra link needs a CA key a pinned root vouches for, and the same shape with a forged link, a link that is not a CA or the deep copy expired is still refused (`refusesTheSevenCertificatePathWhenOneLinkIsBroken`). Apple's chains are leaf, intermediate, root, so no receipt Apple signs has the shape ([evidence](../evidence/2026-10-12-java-path-length-bound.md)) | none: the expired-copy shape could become a case that allows both; none was added. `acceptsAnyPathTheBuilderValidatesWhateverItsLength` pins Java's ok; the evidence's Go probe measured the core's refusal before Q126 b |
  | A receipt signer seven certificates below a pinned root whose last CA is self-issued (its issuer's name, a fresh key), no certificate carrying key identifiers | not measured | ok (Q120 a, 2026-10-12): the walk has no round bound, and BouncyCastle's builder returns the path. Since 2026-12-01 the builder has no maximum path length; before that 1.86 returned this path under the JDK's default `maxPathLength` of 5 | `UNTRUSTED_CHAIN`, "chain does not reach a pinned root", whatever the length (measured 2026-10-12 at seven and at three). Without key identifiers OpenSSL's issuer lookup (`X509_check_issued`: names, then key identifiers) cannot tell the self-issued CA from its same-named issuer: it takes the first and never backtracks, so the signer's signature fails under the issuer's key. Offered the self-issued CA first, it reads it as self-signed (an absent AuthorityKeyIdentifier passes `X509_check_akid`) and ends the path short of the root. Until Q126 b the walk's six rounds refused it before OpenSSL saw it, as "signer certificate is not issued under a pinned Apple root" | Substrate divergence in OpenSSL's issuer lookup; the core fails closed. Java accepts nothing unsigned: every link is signed under a pinned root and judged by PKIX at the instant, and the markers and the ten-certificate cap apply. Apple's certificates carry key identifiers, so no receipt Apple signs has the shape. The same path with distinct CA names, seven below the anchor, verifies in both since Q126 b (`receipt/accept-a-path-of-seven`) | `receipt/reject-a-path-of-seven-with-a-self-issued-tail`, which allows ok and `UNTRUSTED_CHAIN`. `acceptsASelfIssuedTailTheBuilderValidates` pins Java's ok; `a_self_issued_ca_without_key_identifiers_ends_the_path_whatever_its_length` (rust/tests/trust_pinning.rs) the core's refusal |
  | A receipt signer eight to ten certificates below a pinned root, every CA with its own name and key (ten is the most the ten-certificate cap admits, the root left out of the bag) | not measured | ok since 2026-12-01, when `ReceiptCore.validateChain` gave BouncyCastle's builder no maximum path length (-1): measured at eight, nine and ten ([evidence](../evidence/2026-12-01-java-unbounded-path-builder.md)). Until then `UNTRUSTED_CHAIN`, "signer chain does not validate to a pinned Apple root" (measured at eight on 2026-10-12): the walk had no bound, but the builder ran under the JDK's default `maxPathLength` of 5. 1.86 applies that one certificate too leniently and stopped at seven; 1.87 counts it in non-self-issued intermediates and stopped at six, which refused `receipt/accept-a-path-of-seven`; with self-issued CAs on the path the two answered differently again | ok (Q126 b, 2026-10-12): the core sets no path length of its own, its walk runs until a round accepts nothing, and OpenSSL's default depth of 100 is out of reach under the cap | No divergence since 2026-12-01 (owner). Accepted by the owner (Q126 b) as the mirror of Q120 a: a path a pinned root vouches for link by link is accepted whatever its length. Every link is signed under a pinned root and judged by PKIX at the instant, the markers apply and the cap bounds the work, so neither accepts anything unsigned. Java's refusal was its builder's default, not a policy of its own, and the move to BouncyCastle 1.87 showed the default is not one bound: holding Java at seven took code keyed on the BouncyCastle release, and the releases still differed on self-issued CAs. Removing it is Java's own rule applied, not a check added to match the core. Apple's chains are leaf, intermediate, root | `receipt/accept-a-path-of-eight`, which expects ok since 2026-12-01 (it allowed ok and `UNTRUSTED_CHAIN` before). `a_receipt_verifies_eight_and_ten_certificates_below_the_anchor` (rust/tests/trust_pinning.rs) pins the core's ok at eight and at the cap; `acceptsAPathOfEightAndOneAsLongAsTheCertificateCapAdmits` pins Java's |
  | A receipt date of 0000-01-01T00:00:00Z at the endpoint, whose `_pst` time falls in the year -1 (2 BC) | not measured | `-0001-12-31 16:07:02 America/Los_Angeles` (`java.time`'s `uuuu`: a sign and four digits) | `-001-12-31 16:07:02 America/Los_Angeles` (jiff's `%Y`: four characters with the sign counted) | Both are the same instant and every other field agrees. No Apple receipt carries a year-0000 date, and Apple's rendering of one is unknown, so neither form is preferred (owner, 2026-10-07) | `endpoint/rfc3339-dates-render` (the case pins other purchases' dates, not this one) |
  | A SignerInfo whose signedAttrs or unsignedAttrs field holds something other than Attributes, first or second, beside a SignerInfo that verifies | not measured | ok (owner, 2026-10-12): BouncyCastle reads the attributes only while verifying, so the broken SignerInfo is `INVALID_SIGNATURE` and the other one decides; from Q65 until then Java read every SignerInfo's attributes first and answered `MALFORMED` | `MALFORMED` | OpenSSL decodes every SignerInfo, attributes included, when it parses the SignedData, so one that does not parse is a SignedData that does not. Java's ok still needs a SignerInfo whose signature verifies over the returned content under a pinned chain, so the cases allow both | `receipt/reject-malformed-signed-attrs-in-the-first-signer`, `receipt/malformed-signed-attrs-in-the-second-signer-does-not-crash`, `receipt/reject-malformed-unsigned-attrs-ahead-of-a-genuine-signer-info` |
  | A SignedData with its certificates field `[0]` twice, or a certificate on the path with its extensions field `[3]` twice inside the TBS its issuer signed, everything else genuine | not measured | Under BouncyCastle 1.87, the pin since 2026-12-01: `MALFORMED` for the two receipt shapes and `INVALID_CERTIFICATE` for the `x5c` one, since 1.87 accepts an optional field once and in order. Under 1.86, the floor: ok, since 1.86 lets a repeated field replace the first | `MALFORMED`, "malformed CMS structure: not a CMS ContentInfo"; `INVALID_CERTIFICATE` for the `x5c` one | OpenSSL decodes the whole ContentInfo, and each `x5c` certificate, with its templates, which refuse a repeated field. Until 2026-12-01 Java verified all three and `tools/differential/recorded.json` carried them; under the pin it answers as the core does, and the divergence remains only where a consumer resolves 1.86. Nothing unsigned is accepted either way, and the cases allow both | `receipt/certificates-field-twice-does-not-crash`, `receipt/intermediate-with-the-extensions-field-twice-does-not-crash`, `signed-data/intermediate-with-the-extensions-field-twice-does-not-crash` |
  | Apple's genuine SignerInfo with its signatureAlgorithm relabelled md2WithRSAEncryption (1.2.840.113549.1.1.2), alone | not measured | `INVALID_SIGNATURE`: BouncyCastle hashed with the label's MD2, which Apple's DigestInfo does not match; since Q136 a (2026-10-13) the label is refused before anything is hashed | ok (measured 2026-10-13 with `cargo test`) | OpenSSL reads an RSA SignerInfo's signatureAlgorithm only to choose PKCS#1 v1.5 or RSASSA-PSS and hashes with the digestAlgorithm, Apple's SHA-256, so Apple's signature verifies. The label is unsigned packaging Apple never writes; Java refuses a receipt whose signature is Apple's, as it did before the label was refused, and nothing unsigned is accepted either way | `receipt/reject-a-signer-info-signed-md2-with-rsa`, which allows both |
  | Apple's genuine SignerInfo with more than 1,000 unsigned attributes appended, alone | not measured | `MALFORMED`, "signer certificate not embedded", since Q143 (2026-10-13): a SignerInfo with more than 1,000 attributes, signed and unsigned together, is left out before BouncyCastle builds its tables of them, and none is left | ok, read from the sources and not measured | Unsigned attributes are outside Apple's signature, OpenSSL verifies the signature without reading them, and the core's value budget (100,000) is far above 1,001 attributes of a few values each. The attributes are unsigned packaging Apple never writes (Apple's SignerInfo carries none); Java refuses a receipt whose signature is Apple's, as in the md2 relabel row above, and nothing unsigned is accepted either way | none: `aSignerInfoAtTheAttributeCapVerifiesAndOneOverIsLeftOut` pins Java's answer under the test PKI |
  | A certificate with more than 1,000 extensions that would not otherwise decode, such as the 1,001-extension stranger with its signature BIT STRING's unused-bits octet set to 1, in a receipt's bag beside Apple's chain or as an x5c entry | not measured | passed over since Q143 (2026-10-13): the receipt is ok; an x5c leaf or intermediate is a null link, `UNTRUSTED_CHAIN`, and an x5c[2], which is never read, leaves the JWS ok. Until then BouncyCastle's parse threw: `MALFORMED` in the bag, `INVALID_CERTIFICATE` in x5c | `MALFORMED` in the bag, `INVALID_CERTIFICATE` in x5c, read from the cases named here and not measured | The core decodes every bag and x5c entry, so one that does not decode is a defect of the input. Java counts the extensions before BouncyCastle parses the certificate by design, since the parse is what builds the table the cap bounds, so an entry over the cap is passed over whether or not the rest of it would parse. Passing over only removes a certificate: the bag is unsigned packaging and still needs Apple's signature under a pinned chain, and the x5c array sits in the signed JWS header, so only Apple's leaf key could send an undecodable x5c[2]. Nothing unsigned is accepted either way | none: Java's answer was reproduced on the committed `thousand-and-one-extensions-stranger.der` with one octet changed (round-7 review, 2026-10-13); `receipt/reject-a-stranger-whose-signature-bit-string-is-unaligned` and `transaction/reject-x5c-root-that-is-not-a-certificate` pin both implementations under the cap |
  | Apple's genuine SignerInfo with its signatureAlgorithm relabelled sha256WithRSAEncryption (1.2.840.113549.1.1.11), its parameters a SET of a SET of a UTF8String, alone | not measured | `MALFORMED`, "signer certificate not embedded", since Q140 a (2026-10-13): a SignerInfo whose digest or signature algorithm parameters hold a SET is left out before BouncyCastle sorts the SET to compare it with a CMSAlgorithmProtection attribute, and none is left | ok, measured 2026-10-14 with `cargo test`; the scan measured the shape nested 26 deep from 4.7 KB to the cap within the depth bound and the value budget ([October cost scan][octscan]) | OpenSSL reads an RSA SignerInfo's signatureAlgorithm only to choose PKCS#1 v1.5 or RSASSA-PSS and ignores its parameters, so Apple's signature verifies. The label is unsigned packaging Apple never writes; Java refuses a receipt whose signature is Apple's, as in the md2 relabel row above, and nothing unsigned is accepted either way | `receipt/reject-a-signer-info-labelled-with-parameters-holding-a-set`, which allows both |
  | A certificate-bag entry beside Apple's chain whose issuer and subject each hold a SET as a commonName value | not measured | ok since Q140 a (2026-10-13): `PreTrustScreen.convertible` passes over a bag entry whose names hold a value that is not a string, and Apple's chain verifies | `MALFORMED`, "malformed CMS structure: not a CMS ContentInfo", measured 2026-10-14 with `cargo test`; the scan measured the shape nested 23 deep from 5.7 KB to the cap ([October cost scan][octscan]) | OpenSSL's Name grammar refuses a SET as an attribute value at any size or depth (`tag2bit` maps tag 17 outside `ASN1_PRINTABLE`'s mask), so the whole ContentInfo fails to decode whatever the bounds. Apple's names hold PrintableString and UTF8String; the core fails closed on unsigned packaging, the direction the nesting rows above record, and nothing unsigned is accepted either way | `receipt/accept-genuine-beside-a-stranger-whose-names-hold-a-set`, which allows both |
  | A genuine RSASSA-PSS signature on a receipt, under the test PKI | not measured | ok since Q142 a (2026-10-13): the saltLength is bounded by the signer's key before BouncyCastle builds a verifier, because building one allocates it. Earlier the same day, under Q137 a, the label was refused and the receipt was `INVALID_SIGNATURE` | ok (measured 2026-10-13) | OpenSSL verifies PSS. Apple does not sign receipts with RSA-PSS today, but an input Apple signed must not be refused after a future change on its side (Q142 a), so Java bounds the salt instead of refusing the label and the case, which allowed both, now expects ok of both | `receipt/signer-rsa-pss-does-not-crash` |
  | A receipt date whose offset moves the instant past 9999-12-31T23:59:59.999Z or before 0000-01-01T00:00:00Z (`9999-12-31T23:59:59-00:01`, `0000-01-01T00:00:00+00:01`) | not measured | read (owner, 2026-10-12): a `long` holds the instant and the endpoint's `uuuu` renders the year | null, kept raw | jiff's calendar ends at 9999, so the core reads only dates it can render. Before trust only the creation date is read, and such a date only moves the chain instant to where no certificate is valid (`INVALID_CERTIFICATE`); the other dates are informational | `receipt/rfc3339-date-forms` (purchases 318 and 319 are not pinned) |
  | A JWS whose `x5c` is leaf, root, root: the pinned root issued the leaf directly and stands in `x5c[1]`, carrying the WWDR marker, every signature genuine | not measured | ok: `authenticateTopDown` finds the root signed by a pinned root (itself) and a CA, and the leaf signed by it; PKIX validates `[leaf, root]` against the anchor; both markers are there | `UNTRUSTED_CHAIN` (measured 2026-10-31 with `cargo test`): OpenSSL builds leaf, root, two certificates, and `validate_pair` accepts only leaf, `x5c[1]`, pinned root ("path is not leaf, x5c[1], pinned root", read from the source) | Every certificate is signed under the pinned root, so nothing unsigned is accepted either way. Apple's roots carry no WWDR marker, so a leaf one of them signed directly would fail Java's marker check as `INVALID_CERTIFICATE_PURPOSE` (read from `JwsCore`, not measured), and Apple's chains are leaf, intermediate, root (recorded 2026-10-31, no code in either implementation) | `signed-data/reject-an-x5c-whose-intermediate-is-the-root`, which allows ok and `UNTRUSTED_CHAIN` |
  | A genuinely signed JWS whose header nests 65 deep, or carries a member name of 50,001 characters or an integer of 1,001 digits | `MALFORMED` | `MALFORMED` for the name and the integer (Jackson's defaults: names 50,000, numbers 1,000); ok for the nesting since 2026-10-05 (Jackson's default depth, 1,000; `BoundedJson`'s 64 before) | ok (port-defined 2026-10-01) | The core reads a document into a map of raw member values and skips what nobody reads, with no nesting or length bound of its own (R40); the size caps bound the work. An Apple header carries `alg` and `x5c`, two levels deep, so the cases allow both | `signed-data/reject-a-header-nested-65-deep`, `signed-data/reject-a-header-member-name-of-50001-characters`, `signed-data/reject-a-header-number-of-1001-digits` |
  | A genuinely signed JWS payload nested 65 deep | `UNREADABLE_PAYLOAD` | ok since 2026-10-05 (Jackson's default depth, 1,000; `UNREADABLE_PAYLOAD` before) | ok (port-defined 2026-10-01) | The same reader: the payload is read, `signedDate` with it, and the signature verifies. Nothing unsigned is accepted; the case allows both | `signed-data/unreadable-payload-nested-65-deep` |
  | A JWS payload whose `signedDate` is a number of more than 1,000 digits, beside a `receiptCreationDate` | not measured | the chain at the clock: Jackson's `maxNumberLength` (1,000) fails the whole read, so no date is read, and a payload whose signature verifies ends at `UNREADABLE_PAYLOAD` | the chain at `receiptCreationDate` | A number past `i64` is no instant, so the core skips `signedDate` and takes its stand-in (Q67). Apple never emits such a number, so a JWS that carries one is forged; there each implementation still fails, and only the reason can differ | none: no case pins it |
  | A `verifyReceipt` request body nested 65 deep around a genuine receipt | `{"status":21002}` | `{"status":0}` since 2026-10-05 (Jackson's default depth, 1,000; 21002 before) | `{"status":0}` (port-defined 2026-10-01) | The same reader over the body: `receipt-data` is read and the receipt verifies. An endpoint case lists the `/status` values it allows with `oneOf` since 2026-10-01 | `endpoint/request-body-nested-65-deep-answers-21002` |
  | A lone surrogate escape (`\ud800` with no low surrogate) in a JWS header or payload member name, in `alg`, in an `x5c` entry or in `receipt-data` | read as U+FFFD, so an unknown name is ignored and a value fails later (an `x5c` entry as `INVALID_CERTIFICATE`) | reads on: Jackson keeps the lone surrogate in the `String` | `MALFORMED` for a header or a request body, `UNREADABLE_PAYLOAD` for a signed payload (port-defined 2026-10-01) | `serde_json` refuses a lone surrogate escape in a name or in a string it decodes (R40); the document is then not the object that was signed for, and nothing unsigned is accepted. Apple's documents are ASCII | none: no case pins it |
  | A lone surrogate escape in a member name inside `data` or `summary` of a genuinely signed JWS payload | not measured (the 0.7 answers carry no environment) | reads on: Jackson keeps the name, and the container's `environment` is read | ok, without that container's environment (port-defined 2026-10-03) | The core reads `data` and `summary` for the environment alone, and `serde_json` refuses the name (R40), so the container states none; the payload and the signature are unchanged. Apple's documents are ASCII | none: no case pins it; R42 |
  | A genuine receipt whose eContent is re-encoded as a constructed `OCTET STRING` with a chunk of another tag (a `UTF8String`, an `INTEGER`), the joined octets unchanged | `MALFORMED` | `MALFORMED` (BouncyCastle 1.86's parser refuses it, "unknown object encountered in constructed OCTET STRING", measured 2026-10-05; the verdict is read from `ReceiptCore.verifySignature`, which maps that `IOException` to `MALFORMED`, not run; [duplicate checks][dupchecks]) | ok (owner, 2026-10-05) | X.690 8.7.3 allows only `OCTET STRING` chunks, but OpenSSL joins chunks of any tag or class, and the joined octets are both what the signature covers and what the payload is read from, so nothing unsigned is accepted. The core dropped its own chunk check on the eContent; payload attribute values and the Xcode wrap keep theirs (`UNREADABLE_PAYLOAD`). Apple's receipts are DER and never chunk a string | none: no case pins it; `rust/tests/receipt_negative.rs` |
  | A receipt whose outer `ContentInfo.contentType` is not `signedData` (`id-data`, or an OID nobody assigned) around a genuine SignedData, or whose `digestAlgorithms` SET carries another tag byte (`0x58` for `0x30`) | not measured | ok: BouncyCastle decodes the content as SignedData without reading the OID, and reads the SET whatever its tag | `MALFORMED` (`not a CMS SignedData`; the tag, from the envelope walk) | Neither field is under the signature. The core reads the OID so that OpenSSL's SignedData accessors are only called on a SignedData; Java needs no such guard. Apple sends `signedData`, and nothing unsigned is accepted either way (recorded 2026-10-05, owner: no code in either implementation) | none: measured by a review probe, not a case |
  | An `x5c` entry that decodes to a certificate followed by more bytes: trailing octets or a second certificate | not measured | ok: Java reads the first ASN.1 object of an entry and stops, as `CertificateFactory.generateCertificate` did; PEM text and a PKCS#7 certs-only bundle holding the leaf were ok too, and are `INVALID_CERTIFICATE` since Q140 a (2026-10-13), when x5c moved to `Certificate.getInstance` | `INVALID_CERTIFICATE` | The header is signed, so an Apple-signed JWS never carries one, and a foreign one still chains to no pinned root. `transaction/reject-x5c-leaf-with-line-breaks` is refused by both for its base64, before the bytes are read (recorded 2026-10-05, owner: no code) | none: measured by a review probe and `X5cTrailProbe` ([pre-trust shape][pretrustshape]), not a case |
  | Signed attributes in DER order, one of which holds its values out of DER order | not measured | since Q140 a (2026-10-13) ok when the signature covers the bytes as sent and `INVALID_SIGNATURE` when it covers the values sorted; the reverse before | ok when the signature covers the values sorted, `INVALID_SIGNATURE` over the bytes as sent | OpenSSL re-encodes the attributes in the order sent and each attribute's SET OF values in DER order (measured 2026-10-13, `SignedAttrsOrderProbe`); Java hashes the bytes as sent, so that a cap-sized nested value is not sorted before trust. RFC 5652 5.3 requires DER, so neither input comes from a conforming signer, and each answer still needs a signature by a key under a pinned chain. Apple's receipts carry no signed attributes | none: measured by an evidence probe, not a case |
  | A leaf whose AuthorityKeyIdentifier names a key other than the issuing intermediate's SubjectKeyIdentifier, in a JWS `x5c` chain that otherwise verifies | not measured | ok: BouncyCastle's PKIX validator matches issuer by name and signature, not by key identifier | `UNTRUSTED_CHAIN` (OpenSSL checks the identifiers) | The signature still has to verify under the intermediate's real key, and Apple's chains carry matching identifiers (recorded 2026-10-05, owner: no code) | none: measured by a review probe, not a case |
  | An ES256 JWS whose leaf key is on a curve other than P-256 with a 32-byte order (secp256k1, brainpoolP256r1) | not measured | ok: the 64-byte signature verifies under whatever curve the leaf names | `INVALID_SIGNATURE` | RFC 7518 ties ES256 to P-256. Apple's leaves are P-256 and a foreign leaf chains to no pinned root; a P-384 leaf is `INVALID_SIGNATURE` in both (recorded 2026-10-05, owner: no code) | none: measured by a review probe, not a case |
| A version 1 or 2 certificate that carries extensions, on the path | not measured | refused at parse (BouncyCastle: "version 1 certificate contains extra data") | ok | OpenSSL and the core accept any version from 1 to 3 and read the extensions whatever it says. Apple's certificates are v3, and the path is signed either way (recorded 2026-10-05, owner: no code) | none: measured by a review probe, not a case |
  | An authorityInfoAccess or certificatePolicies extension whose value does not decode, on a certificate on the path | not measured | refused at parse: BouncyCastle decodes both | ok | OpenSSL does not cache either (`crypto/x509/v3_purp.c:443-733`) and the core asks for no policy check, so nothing decodes them. The certificate is still signed by its issuer, and Apple's certificates carry extensions that decode (recorded 2026-10-05, owner: no code) | none: measured by a review probe, not a case |

  The four rows recorded on 2026-10-05 above the last two came out of
  the Java round-3 review ([probes][javabc3]): Java accepts four
  shapes the core refuses, none of them in a signed field or producible
  by Apple. The owner chose to record them rather than write code in
  either implementation to match the other, the rule above.

  The core's own X.509 reader (`Certificate::is_readable`: version 1 to
  3, signature bits in whole octets, no extension OID twice, a
  basicConstraints and a keyUsage that decode) was examined on
  2026-10-05 and kept (owner, Q57, revised on that evidence). Under the
  adapter's verify flags OpenSSL checks no version (`x509_vfy.c:700`
  reads it only under `X509_V_FLAG_X509_STRICT`), judges a repeat or a
  decode failure only among the extensions it caches, and reads a
  signature's bits only when it verifies that signature; removing the
  reader made refusals verify, and removing only its decode check moved
  four cases where the core and Java agreed into divergences ([reader
  kept][reader]). Its version is now compared as OpenSSL's `long`, as
  every build reads it. The last two rows of the table came out of that
  review.

  The core's ASN.1 header walk (`rust/openssl/src/walk.rs`) was examined
  on 2026-10-06 and kept (owner, Q63). It carries the bounds, 32 levels
  and 100,000 values, nothing after the outermost value, each
  constructed string handed to OpenSSL at its outermost level, and
  0.7's grammar rules: a primitive of a constrained type must decode
  wherever it stands, no end-of-contents inside a definite length, no
  high-tag-form header or five-octet length in a payload, only OCTET
  STRING chunks in a constructed OCTET STRING. OpenSSL applies none of
  those rules inside a SEQUENCE it keeps whole (an unsigned attribute,
  algorithm parameters, a Name value, the fields after a receipt
  attribute's value), reads a high-tag form for any tag number and joins
  chunks of any type, so the rules duplicate nothing ([walk
  counter][walk]). Reduced to a counter the walk would move ten pinned
  cases, one of them a refusal before the signature, to port-defined; a
  middle shape keeping the envelope rules would move four pinned
  payload cases where the core, 0.7 and BouncyCastle agree today, and
  reverse the 2026-09-30 choice above, for 214 lines and no other gain.
  Reopen only on new evidence: an OpenSSL release that decodes inside a
  kept SEQUENCE or refuses high-tag forms or foreign chunks itself
  (rerun the note's probe through `aprv.wasm`, since it ran on a 64-bit
  native build and `asn1_lib.c` reads lengths up to `sizeof(long)`),
  Apple observed emitting one of those forms, or Java's answer on those
  four cases changing.

  Java's parse before trust was measured on 2026-10-05 and accepted as
  it is (owner, Q62, 2026-10-06). Java reads every top-level attribute
  of the payload into its type and octets before any signer is matched,
  with no value budget; the 3 MiB cap bounds it. At the cap, 195,562
  tiny attributes cost about 0.2 s, 144 MiB of allocation and about
  66 MiB more peak heap than a genuine receipt, roughly twice what a
  genuine receipt of that size allocates; one unsigned attribute of a
  million empty values, which BouncyCastle's own CMS parse builds,
  costs about 0.19 s and 14 MiB ([parse cost][javaparse];
  THREAT-MODEL.md §3.7; java/README.md sizes the heap by the
  concurrency limit, an estimate from that first-call figure). A value
  budget or a streaming date reader in Java was rejected: each is a
  second ASN.1 reader beside BouncyCastle, the kind removed on
  2026-10-01, and neither reaches the unsigned-attribute cost. Reading
  the date only after the signature would remove the pre-trust read in
  both implementations, but it reorders §3.3 and changes which failure
  a receipt that is both unsigned and expired reports, in the core,
  Java and the fixtures together; it was not measured. Reopen only if a
  shape is measured well above that cost at the cap, the input cap
  rises, a BouncyCastle release changes the tree it builds, or §3.3 is
  reordered.

  Several SignerInfos follow RFC 4853 (owner, Q65, 2026-10-06). Both
  implementations try up to four in order and the first that verifies
  decides, and a SignerInfo whose algorithms the library does not
  implement is one that does not verify ("MUST gracefully handle
  unimplemented signature algorithms"). Java used to stop there with
  `MALFORMED`, so an unknown digest placed ahead of Apple's SignerInfo
  refused a receipt the core accepted; it now tries the next one. The
  row that recorded the unknown digest as a divergence is gone, and two
  shared cases pin the agreement:
  `receipt/reject-a-signer-info-in-an-unimplemented-digest` and
  `receipt/accept-a-genuine-signer-info-behind-one-in-an-unimplemented-digest`.
  Java refuses, the same way, eight digests it does implement (owner,
  Q134 a, 2026-10-13): GOST R 34.11-94 (1.2.643.2.2.9), MD2
  (1.2.840.113549.2.2), Whirlpool (1.0.10118.3.0.55), GOST R
  34.11-2012 256 and 512 (1.2.643.7.1.1.2.2, .3) and DSTU 7564 256,
  384 and 512 (1.2.804.2.1.1.1.1.2.2.1, .2, .3), none a hash Apple
  signs receipts with. The digestAlgorithm is unsigned, and BouncyCastle
  digests the whole content with it once per SignerInfo before any
  signature is checked: four SignerInfos naming Apple's public leaf and
  declaring GOST R 34.11-94 cost about 1.2 s warm and up to 1.8 s cold
  on Java 8 at the receipt cap, against about 0.09 s warm for SHA-256.
  Over the same bytes on BouncyCastle 1.86 the eight cost 2.9 to 25
  times SHA-256 and every other digest it resolves at most 2.6 times.
  `DigestDenylistCostTest` re-measures that on every build against a
  band, refused above 2.4 and allowed below 4.0, so a digest near the
  boundary cannot flap. RIPEMD-160, now the slowest digest accepted,
  costs about 0.2 s warm at the cap ([digest cost][digestcost]). It is
  a denylist, so a fast digest added later needs no code change. The
  core answers `INVALID_SIGNATURE` for all eight because it loads only
  OpenSSL's default provider, which implements none of them, so this is
  a convergence, not a divergence:
  `receipt/reject-a-signer-info-in-a-refused-digest` (MD2) pins it, and
  the refused SignerInfo is skipped like any other that does not verify.

  The signatureAlgorithm is unsigned as well. Java refuses one label the
  same way, before `signer.verify`, and bounds the RSASSA-PSS saltLength
  whatever the label, before BouncyCastle builds a verifier (owner, Q136 a
  and Q142 a, 2026-10-13). With signed
  attributes, BouncyCastle hashes them with the digest the label names
  before any signature is checked, so md2WithRSAEncryption
  (1.2.840.113549.1.1.2) ran MD2 over them whatever the digestAlgorithm
  said: about 0.26 s at the cap against 0.03 s for rsaEncryption. It is
  the only slow label: over every Signature OID BouncyCastle 1.86
  registers, for an RSA and an EC key, it costs 16 times rsaEncryption and
  every other label at most 2.4 times, and `DigestDenylistCostTest` now
  re-measures that against the same band. RSASSA-PSS
  (1.2.840.113549.1.1.10) is bounded for its parameters: BouncyCastle
  allocates an array of the unsigned saltLength while it builds the
  verifier, so a saltLength of 1,000,000,000 threw `OutOfMemoryError` out
  of `verifyReceipt`, 2 to 22 s into the call, before a signature byte
  was compared ([pre-trust re-encoding][pretrust]). Q137 a refused the
  label outright; Q142 a replaced that the same day with the bound
  certificates already had (Q140 a, below), because a refusal would turn
  away a PSS signature Apple made after a future change on its side.
  Java now requires the saltLength to fit the signer's RSA key, at most
  emLen - hLen - 2 octets (RFC 8017 9.1.2), in the content verifier
  provider it hands BouncyCastle, so the check sees the algorithm
  BouncyCastle is about to build and not the label. BouncyCastle
  resolves the label through its CMS name tables and keeps the label's
  parameters, so more labels reached the same PSS verifier: the EAC
  labels id-TA-RSA-PSS-SHA-256 and -SHA-1 (0.4.0.127.0.7.2.2.2.1.4 and
  .3), and id-alg-composite with a PSS part. With the RSASSA-PSS label
  refused and a saltLength of 1,000,000,000, the EAC labels threw
  `OutOfMemoryError` out of `verifyReceipt` after 3 to 23 s, and the
  composite cost 0.5 to 6 s a call before its signature failed to parse
  (measured 2026-10-13, JDK 21). A salt that does not fit is
  `INVALID_SIGNATURE`, "the RSASSA-PSS label does not fit the signer's
  key", 7 to 16 ms warm on every route. id-alg-composite
  (1.3.6.1.4.1.18227.2.1) is the generic composite that the individual
  draft draft-ounsworth-pq-composite-sigs defined from -01 (January 2020)
  until -09 (May 2023) removed it, and it is now refused by the label in
  that same provider (owner, Q144 a, 2026-10-13), because its cost does
  not need a PSS part: its parameters name any number of parts, and
  BouncyCastle builds one Signature per part and, with no signed
  attributes, streams the whole content into each. A copy of the genuine SignerInfo with 1,000
  sha256WithRSAEncryption parts ahead of it cost 15.6 s a call at the
  cap, 6.8 s over 1 MB, 20 s with 3,000 parts, and 50,000 parts threw
  `StackOverflowError` out of `verifyReceipt`; refused, it is
  `INVALID_SIGNATURE`, "the composite signature label is refused". A
  certificate with that label goes the same way in `AppleTrust.signedBy`,
  where BouncyCastle's X.509 class compares the whole list of parts once
  per part: a bag entry naming a pinned RSA root with 20,000
  ecdsa-with-SHA256 parts cost 18 to 47 s from a 0.5 MB receipt that
  still verified, and is now signed by nobody. The per-pair composite
  OIDs of the LAMPS draft (IANA 1.3.6.1.5.5.7.6.37 to .54 since draft
  -13), which BouncyCastle verifies through their own SPI and not
  through `createCompositeVerifier`, stay accepted. The core has no
  verifier for the generic OID, so
  `receipt/reject-a-signer-info-labelled-with-the-generic-composite-oid`
  is `INVALID_SIGNATURE` and
  `receipt/accept-genuine-beside-a-stranger-labelled-with-the-generic-composite-oid`
  ok in both ([pre-trust re-encoding][pretrust]). The core never hashes
  with the label: OpenSSL takes the digest from the digestAlgorithm alone
  and reads an RSA SignerInfo's signatureAlgorithm only to choose PKCS#1
  v1.5 or PSS, so the label costs it nothing, and Apple's SignerInfo
  relabelled md2WithRSAEncryption verifies there, a row in the table
  above. It answers `INVALID_SIGNATURE` for Apple's SignerInfo relabelled
  PSS with that salt, so
  `receipt/reject-a-signer-info-labelled-rsa-pss-with-a-huge-salt`
  expects it of both; a genuine PSS signature is ok in both, and
  `receipt/signer-rsa-pss-does-not-crash` now expects ok.

  Two pre-trust re-encodings in Java are gone (owner, Q135 a,
  2026-10-13). Re-encoding ASN.1 to DER sorts every SET by its members'
  encodings, so a cap-sized value of SETs nested 30 deep cost seconds.
  `ReceiptCertificates.decode` re-encoded each bag entry before parsing
  it as a certificate (about 3 s at the cap) and now reads it as parsed;
  nothing needed the re-encoding. BouncyCastle hashes the SignerId for its
  one-signer `SignerInformationStore`, and `BCStrictStyle` compares it with
  each embedded certificate's issuer, through a canonical string that
  re-encodes every value that is not a string (about 11 s at the cap, 4.5
  to 12.5 s for a flat SEQUENCE of INTEGERs). Java now leaves out a
  SignerInfo whose issuer holds a value that is not a string, before
  either, and answers `MALFORMED`, "signer certificate not embedded", when
  none is left, as it did. Every name in Apple's certificates holds
  strings, and BouncyCastle never matches a value that is not a string
  with one that is, so the SignerInfo left out could not have named an
  Apple certificate. Each shape now costs its parse, 0.25 to 0.9 s at the
  cap, the parse cost recorded above. At the cap the core refuses all of
  them before OpenSSL decodes anything, at its depth bound (32) or its
  value budget (100,000), so the verdicts already agreed: `MALFORMED` in
  both, measured 2026-10-13 with `core_shapes.rs`. Smaller ones agree for
  other reasons: OpenSSL's Name grammar refuses a SET value at any size,
  and an issuer holding a SEQUENCE names no embedded certificate
  ([October cost scan][octscan]). The inputs are 2.3 MB, so
  `UnauthenticatedKeyCostTest` pins them, not a shared case. A bag entry
  shaped as a certificate whose names or algorithm parameters hold such a
  value is not bounded by this: BouncyCastle's X.509 class encodes them
  as it builds the certificate, 3.4 to 7 s at the cap, and the receipt it
  rides on verifies. Bounding it needs a rule of Java's own (a value
  budget, or refusing such names and parameters), the owner's choice;
  Q140 a below is that rule.

  Java passes over a certificate whose conversion would sort a SET the
  sender nested (owner, Q140 a, 2026-10-13). BouncyCastle's X.509 object
  DER-encodes the names and the signature parameters as it is built, the
  TBS as it is verified and the whole certificate as it is compared, so
  one bag entry shaped as a certificate, with a cap-sized value of SETs
  nested 30 deep in a name or in algorithm parameters, cost 3.6 to 17 s
  a call on JDK 21, and 6.8 to 17 s when it also carried the signer's
  serial so that `ReceiptCertificates.signers` compared its issuer; the
  receipt verified. The X.509 grammar leaves two places open to any
  ASN.1, a name's attribute values and the parameters of the three
  AlgorithmIdentifiers, so `PreTrustScreen.convertible` requires every name
  value to be a string and no parameters to hold a SET.
  `ReceiptCertificates.decode` skips an entry that fails, after the
  decode checks, so an entry that does not decode is still `MALFORMED`,
  and every holder kept has an issuer of strings, which bounds
  `signers()` too. `JwsCore` applies the same check to x5c: a leaf or
  intermediate that fails is `UNTRUSTED_CHAIN`, and x5c[2] is left
  unconverted. Apple's names hold PrintableString and UTF8String and no
  signature or key algorithm defines a SET in its parameters, so no
  Apple certificate is skipped. Each shape now costs about its parse:
  0.4 to 0.85 s warm at 30 deep on JDK 21 and 8, and up to 1.1 s at 50
  deep, where the profile puts the time in `parseCms`. The guard is
  Java's alone, before trust: at the cap the core refuses the same
  receipts at its depth bound or value budget before OpenSSL decodes
  anything (`MALFORMED`, 40 to 100 ms; [pre-trust shape][pretrustshape]),
  the direction the nesting rows above record. Within those bounds the
  two part on names: OpenSSL's Name grammar refuses a SET value at any
  size, so the core answers `MALFORMED` where Java passes the entry over
  and verifies, a row in the table above; a SET in a stranger's label
  parameters, which OpenSSL ignores for an RSA label, leaves the receipt
  ok in both ([October cost scan][octscan]). The inputs are over 100 KB,
  so `UnauthenticatedKeyCostTest` pins them, and two shapes the rule
  leaves to BouncyCastle: a nested SET inside a subjectAltName (0.07 s,
  decoded lazily and never before trust; ok in the core) and one RDN of
  100,000 string values (about 0.5 s, sorted in N log N by BouncyCastle
  1.86; `MALFORMED` in the core, at its value budget). Read through
  `Certificate.getInstance`, an x5c entry is still read up to its first
  object, so the row above on trailing bytes holds for trailing octets
  and a second certificate; PEM text and a PKCS#7 bundle are now
  `INVALID_CERTIFICATE` in Java, as in the core.

  A certificate's signature label is bounded too (owner, Q140 a,
  2026-10-13). Q137 a refused RSASSA-PSS on SignerInfos (a bound since
  Q142 a, above), but a bag entry
  or an x5c certificate that names an RSA root, or a genuine RSA
  intermediate, as its issuer still reached `X509Certificate.verify`,
  and BouncyCastle allocates saltLength bytes as it initialises the
  verifier: with 2,147,483,647 an `OutOfMemoryError` out of
  `verifyReceipt` from a 3.5 KB receipt and out of `verifySignedData`
  from a 2.3 KB JWS, and with 1,000,000,000 about 1 GB and 1 to 20 s a
  call while the receipt verified. `AppleTrust.signedBy` now passes over
  a PSS label whose saltLength exceeds emLen - hLen - 2 for the issuer's
  RSA key (RFC 8017 9.1.2), or whose issuer key is not RSA, before
  anything is built. BouncyCastle refuses a TBS label that differs from
  the outer one before it allocates
  (`X509SignatureUtil.areEquivalentAlgorithms`), so Java no longer
  repeats that check (owner, 2026-10-14, Q181 a), and the salt bound
  covers a PSS label that agrees inside and out. The bound also refuses
  a negative saltLength, which review found: BouncyCastle reads only its
  low 32 bits, so -3,294,967,296 passed as short and allocated
  1,000,000,000 bytes, an `OutOfMemoryError` at `-Xmx1g` in about 1 s,
  now refused in
  milliseconds. The bound comes from the key and the label's
  hash, so a PSS-signed Apple CA would still verify. OpenSSL refuses
  such a signature in the core, and
  `receipt/accept-genuine-beside-a-stranger-labelled-rsa-pss-with-a-huge-salt`,
  Apple's G5 receipt with such a stranger in its bag, expects ok of
  both.

  Java hashes signed attributes as they were sent (owner, Q140 a,
  2026-10-13). BouncyCastle hashed their DER encoding, which sorts every
  SET in the sender's values before the signature is checked: a copy of
  the SignerInfo ahead of the genuine one, carrying one cap-sized
  attribute of nested SETs, cost 2.8 to 4.9 s, and the receipt verified.
  A `SignerInformation` subclass now returns the definite-length
  encoding, the bytes as sent, which for DER input are the bytes RFC
  5652 5.4 signs. It is made at verify time, so attributes that do not
  decode still fail only their own SignerInfo. A SignerInfo whose digest
  or signature algorithm parameters hold a SET, which BouncyCastle sorts
  to compare with a CMSAlgorithmProtection attribute, is left out with
  the issuer check (1.8 to 2.6 s before). Both shapes now cost 0.5 to
  0.9 s warm, the parse and one SHA-256 over the attributes. The core
  verifies Apple's SignerInfo with a SET in its signature parameters,
  since OpenSSL ignores an RSA label's parameters, a row in the table
  above. For attributes out of DER order the two implementations were
  measured: OpenSSL hashes the attributes in the order sent and each
  attribute's values sorted. Java now agrees on the first, where it used
  to sort, which closes the two `attributes-unsorted` rows of the [CMS
  everywhere][cms] table; it parts on the second, a row in the table
  above, in both directions: values signed as sent verify in Java and
  not in the core, values sent out of order but signed sorted (the form
  RFC 5652 5.4 names) verify in the core and no longer in Java. Neither
  comes from a conforming signer, and Apple's receipts carry no signed
  attributes.

  The SET walk behind both skips, the certificate one and the SignerInfo
  one, first read an EXTERNAL's content and not its data value
  descriptor, where BouncyCastle 1.86 puts any element that is not an
  OID, an INTEGER or a tagged object, a SET included. Review found it
  (2026-10-13): the same nested value wrapped in an EXTERNAL passed both
  skips and cost 2.9 to 4.3 s at the cap, 7.5 to 8.8 s with three
  SignerInfos in subjectKeyIdentifier form, and the receipt verified. The
  walk reads the descriptor too since, 0.5 to 0.9 s, and two tests in
  `UnauthenticatedKeyCostTest` pin it. Nested SEQUENCEs with no SET in
  them still cost up to about 3 s at the cap, bounded by BouncyCastle's
  parser depth; the figures for each shape and for the costs left are in
  the [pre-trust shape][pretrustshape] note.

  Java caps two tables BouncyCastle builds keyed by OID (owner, Q141 a
  and Q143, 2026-10-13). A certificate's extensions and a SignerInfo's
  signed and unsigned attributes each go into a `java.util.Hashtable`
  under `ASN1ObjectIdentifier.hashCode`, an unkeyed hash of the OID's
  octets, with chained buckets, so many distinct OIDs that share a hash
  make building the table quadratic in their number. The extensions
  table is built for every bag and x5c entry before any chain is trusted,
  and the attribute tables for a copy of Apple's SignerInfo that anyone
  relaying a receipt can append unsigned attributes to. The review
  estimated about 10^5 extensions under the 3 MiB cap; nothing was
  measured. `PreTrustScreen.MAX_OID_TABLE_ENTRIES` (1,000) is
  counted on the raw TBS before `Certificate.getInstance`: a bag entry
  over it is skipped, as one `PreTrustScreen.convertible` rejects, and an x5c
  leaf or intermediate over it stands for nothing (`UNTRUSTED_CHAIN`);
  an x5c[2] is decoded but never used. The count comes first because the parse is
  what builds the table, so an entry over the cap is passed over even
  when the rest of it would not parse, a row in the table above.
  The same cap (1,000, signed and unsigned
  together) leaves a SignerInfo out before BouncyCastle reads its
  attributes, `MALFORMED`, "signer certificate not embedded", when none
  is left. At either cap a table costs about a million comparisons,
  since each insert scans the bucket twice, an estimate from the
  sources; the table was not built. Each comparison is `Arrays.equals`
  over up to 4,096 octets, and 10^6 comparisons of two 3,000-octet OIDs
  differing in the last octet take 73 to 84 ms warm on JDK 21 (101 to
  109 ms at 4,000 octets, 5 to 6 ms at 8). So one table at the cap is
  roughly 85 to 170 ms, not the few milliseconds first estimated, and
  two tables per certificate about 0.2 to 0.4 s per receipt at worst,
  bounded by the 3 MiB cap and under the band (round-3 vendor review,
  2026-10-14).
  Apple's certificates carry three to eight extensions and Apple's
  SignerInfo no attributes, so no Apple-signed input is refused for its
  own content; a row in the table above records Apple's SignerInfo with
  more than 1,000 unsigned attributes appended, which the core accepts.
  The core reads a stranger and finds it vouches for nothing, so
  `receipt/accept-genuine-beside-a-stranger-with-a-thousand-and-one-extensions`,
  Apple's G5 receipt with a stranger of 1,001 extensions in its bag,
  expects ok of both ([OID tables][oidtables]).

  Java no longer reads every SignerInfo's signed and unsigned attributes
  before trying any (owner, 2026-10-12; it did from Q65 until then).
  The pre-read made a malformed SignerInfo `MALFORMED` at any position,
  as in the core, but it guarded nothing for Java alone: BouncyCastle
  parses the attributes while it verifies, so the broken SignerInfo
  fails as `INVALID_SIGNATURE` and the next one is tried, like any
  SignerInfo that does not verify, and an answer of ok still needs a
  SignerInfo whose signature verifies over the returned content under a
  chain to a pinned root. The divergence has a row in the table above,
  and its three cases allow both answers.
  A review probe found the same change closes three shapes no row
  listed: an unknown signatureAlgorithm OID, RSASSA-PSS with parameters
  that do not decode and a CMSAlgorithmProtection attribute that does
  not decode are `INVALID_SIGNATURE` alone and ok ahead of a genuine
  SignerInfo in both. Apple's verifyReceipt refused every receipt with
  two SignerInfos it was sent ([two SignerInfos][twosigners]; two
  receipts, one family of variants), but the rule is unpublished, and
  accepting exactly one would refuse a genuine receipt the day Apple
  adds a second signature. The SignerInfo that decides is still verified
  over the returned content under a chain to a pinned root. Reopen if
  Apple publishes a rule on SignerInfos or ships a receipt with more
  than one.

  md2WithRSAEncryption as a certificate's signature label is refused
  before any verify in Java (2026-10-14): `AppleTrust.signedBy` treats
  such a certificate as signed by nobody, the label the SignerInfo
  refusal above already names. BouncyCastle ran MD2 over the TBS once
  per issuer whose name matched, and the receipt walk made every
  accepted CA an issuer, copies of the root included: a cap-sized
  stranger beside seven copies of the root cost 2.5 to 2.8 s a call
  with nothing trusted, and 0.05 to 0.2 s after. A copy of a root or of
  an earlier issuer is no longer tried as an issuer. The core cannot
  verify MD2 at all (OpenSSL 4 has none), so the verdicts agree: a
  stranger with that label is passed over and the receipt is ok
  (`receipt/accept-genuine-beside-a-stranger-labelled-md2-with-rsa`),
  and a chain link with it is `UNTRUSTED_CHAIN` in both. Since Q180 a
  (owner, 2026-10-14) the rule is one list: a label is refused when the
  digest it names, resolved with BouncyCastle's
  `DefaultDigestAlgorithmIdentifierFinder`, is in `REFUSED_DIGESTS`,
  which covers a GOST R 34.11-94 label under an EC root, where
  BouncyCastle's own aliases verified it at about 10 times SHA-256
  over the TBS (measured 2026-10-14, 413 ms for 3 MiB against 40 ms).

  Two shared policies are recorded here, not divergences (round-3
  vendor review, 2026-10-14; the owner decides later whether to change
  either). A bag entry that does not decode fails the whole receipt as
  `MALFORMED` in both implementations, even when it is not the
  signer's (`ReceiptCertificates.decode` in Java), unlike the entries
  Java passes over for their cost. And an unknown critical extension
  anywhere on the path refuses the chain in both, as RFC 5280 4.2
  requires (`receipt/reject-intermediate-with-an-unknown-critical-extension`
  and its `signed-data/` twin). Apple's two marker extensions are
  non-critical today, so neither policy refuses anything Apple sends.

  Java aligned on four standard-allowed shapes (owner, Q69,
  2026-10-06). An audit found four places where Java refused
  Apple-signed data the standards allow and the core accepted. Each is
  fixed in Java with a BouncyCastle or JDK facility; the core needs no
  change.
  - **Every certificate a SignerInfo names is tried,** as the
    SignerInfos are: the first whose chain, markers and signature pass
    decides, else the first one's failure. Java took the first match,
    so with a signer named by subjectKeyIdentifier (RFC 5652 §5.3) an
    expired predecessor on the renewed leaf's key (RFC 5280 §4.2.1.2)
    ahead of it refused the receipt, by bag order. The
    `signer-identity-twin` group of `tools/differential/recorded.json`
    is gone: `receipt/genuine-signer-behind-a-copy-of-its-identity-does-not-crash`
    now verifies in both and expects `ok` alone (owner Q74). One shape
    stays apart, with no case: when a bag certificate has no
    subjectKeyIdentifier, BouncyCastle's `SignerId.match` compares the
    SignerInfo's key id with a SHA-1 over the certificate's whole
    SubjectPublicKeyInfo, where OpenSSL's `CMS_SignerInfo_cert_cmp`
    counts no match. A probe
    (`docs/evidence/2026-10-06-cms-ski-fallback.md`) reproduced it: a
    SignerInfo named by that SHA-1, an expired copy carrying it as its
    subjectKeyIdentifier, then a valid renewal on the same key with no
    subjectKeyIdentifier. Java answers ok, the core
    `INVALID_CERTIFICATE`. A key id made by RFC 5280's method 1 matches
    no certificate without the extension in either, so both refuse.
    Both certificates are Apple-chained, so nothing unsigned is
    accepted.
  - **The bag's other CertificateChoices are skipped** (RFC 5652
    §10.2.2, `[0]` to `[3]`), as BouncyCastle's own certificate store
    skips them; each must still be a SEQUENCE. One shape stays apart,
    with no case: an other `[3]` entry whose SEQUENCE does not start
    with an OID is `MALFORMED` in the core, whose OpenSSL template reads
    `OtherCertificateFormat`, and skipped by Java. It is unsigned
    packaging, and the signer is verified either way.
  - **A critical extendedKeyUsage on a CA is accepted** (RFC 5280
    §4.2.1.12). BouncyCastle's PKIX processes it on the end entity
    only; a `PKIXCertPathChecker` now marks that one extension
    processed, asking no purpose of a CA, as the JDK's PKIX and OpenSSL
    ask none. Every other critical extension BouncyCastle does not
    process is still refused.
  - **A critical cRLDistributionPoints on a CA is accepted** (owner,
    Q72, 2026-10-06; RFC 5280 §4.2.1.13). BouncyCastle's PKIX refused
    it as an unknown critical extension, with `UNTRUSTED_CHAIN`, where
    the core accepts it. The same checker now marks it processed too.
    OpenSSL recognises both extensions, and the core asks for no
    revocation check, so a critical cRLDistributionPoints is acted on
    in neither implementation; neither extension is a trust decision.
    Apple's intermediates carry it non-critical today.
  - **A signingTime decides nothing** (RFC 5652 §11.3). The CMS
    verifier is built from the signer's key, so BouncyCastle no longer
    judges the certificate at that time; the chain is judged at the
    creation date, as before.

  The cases: `receipt/accept-a-renewed-signer-behind-its-expired-copy`,
  `receipt/accept-attribute-and-other-certificates-in-the-bag`,
  `receipt/accept-an-intermediate-with-a-critical-extended-key-usage`,
  `signed-data/accept-an-intermediate-with-a-critical-extended-key-usage`,
  `receipt/accept-an-intermediate-with-a-critical-crl-distribution-points`,
  `signed-data/accept-an-intermediate-with-a-critical-crl-distribution-points`,
  `receipt/accept-a-signing-time-before-the-signers-validity` and
  `receipt/reject-a-bad-signature-beside-a-signing-time-before-the-signer`.

  A receipt date is an RFC 3339 `date-time` (owner, Q68, 2026-10-06),
  widening the 2026-09-27 rule that accepted `YYYY-MM-DDTHH:MM:SSZ` and
  nothing else. Apple's Receipt Fields page documents types 12, 21,
  1704, 1706, 1708 and 1712 as an "IA5STRING, interpreted as an RFC
  3339 date" ([Receipt Fields][receiptfields]), and in October 2020 a
  developer reported Mac App Store receipt dates gaining milliseconds
  (`2020-10-03T07:12:34.567Z`), which Apple never confirmed
  ([forum thread][fracforum]). No receipt is known to carry an offset,
  and all 571 date strings in this repository's genuine and Xcode
  receipts are `YYYY-MM-DDTHH:MM:SSZ`. The narrow rule refused nothing
  outright, but a creation date it could not read left the chain to the
  clock, so a genuine receipt with a fractional creation date failed
  `INVALID_CERTIFICATE` once its signing certificate expired. Both
  implementations now read §5.6 exactly: `T` and `Z` in either case
  (§5.6 NOTE), a fraction of any length truncated to the millisecond
  (the digits after the third are dropped, which floors the instant
  before 1970 too), `Z` or `±hh:mm` with hours 00 to 23 converted to
  UTC, and second 60 read as 59 with its fraction kept, as jiff's parser
  reads a leap second (`java.time`'s `LocalTime` refuses it, so Java
  clamps first). The core also requires the instant to lie in
  0000-01-01T00:00:00Z to 9999-12-31T23:59:59.999Z, so every date it
  reads renders at its endpoint; Java dropped that bound (owner,
  2026-10-12; a row in the table above). What is not §5.6 still does not parse: a space for `T`, a
  comma fraction, `+0300`, `+03`, an offset with seconds, omitted
  seconds. The shape stays written out in both (a byte check in
  `rust/src/datetime.rs`, a regular expression in `ReceiptDecoder`):
  jiff's Temporal parser and `java.time`'s ISO formatters each accept a
  different superset (jiff a space separator, omitted seconds, hour-only
  offsets and bracketed annotations; `java.time` omitted seconds and
  offsets with seconds), both stop at nine fraction digits, `java.time`
  refuses offsets past 18 hours, and jiff's `Timestamp` ends 26 hours
  before 9999-12-31T23:59:59Z, so neither parser alone keeps the two
  implementations on one language. The libraries still decide the
  calendar and do the arithmetic. Nine shared cases pin it, among them
  `receipt/rfc3339-date-forms`, `endpoint/rfc3339-dates-render`,
  `receipt/creation-date-with-a-fraction-sets-the-chain-instant` and
  `receipt/creation-date-a-millisecond-past-not-after-is-refused`.
  `receipt/date-grammar` now reads its lowercase `t` and `z`, `.5`,
  `+03:00` and second-60 vectors, and the lowercase-`t` creation date
  that used to leave the chain to the clock is now the chain instant
  (`receipt/creation-date-with-a-lowercase-t-sets-the-chain-instant`,
  renamed from `...-outside-the-grammar-leaves-the-chain-to-the-clock`).

  Lane J-align (2026-09-29) had aligned Java on the four rows marked
  port-defined above, and its round 2 on two more, in Java's own code.
  On 2026-09-30 the owner applied the rule above to that code: each
  rule fired only on a BER form Apple never emits, and each commit
  named OpenSSL's behaviour as its reason, so it imitated the core.
  The code was removed (Java is back to its 0.7 reading, whose nesting
  bound counts chunk levels too), the eight cases list both
  answers, and `tools/differential/recorded.json` names them under one
  group. Divergences that lane found and left for the
  differential campaign (MIGRATION step 1.13) to measure and case: a
  five-octet length on a SET, SEQUENCE or field header inside the payload
  (the core answers `UNREADABLE_PAYLOAD`, Java reads it); a `crls` entry
  that is not a CRL (the core `MALFORMED`, Java verifies
  because it never decodes CRLs); constructed strings of more than six
  levels elsewhere in the envelope (a messageDigest value, a signature,
  an extension value); and a receipt whose path to the eContent uses a
  length of more than four octets, which BouncyCastle reads. (Java's
  byte walk used to give up on such a length and skip its own checks;
  the 6-level check went on 2026-09-30 and the walk itself on
  2026-10-01, so Java has no check left to skip.)
  Round 2 (2026-09-29) aligned Java on two rows above, undone on
  2026-09-30 as said; one more divergence stays open for the
  differential campaign: a constructed
  string of a type other than OCTET or BIT STRING inside the envelope
  (an unsigned attribute value holding a constructed UTCTime), which
  Java answers `MALFORMED` because BouncyCastle cannot build it and the
  core accepts; proposed case: an unsigned attribute value SEQUENCE
  holding a constructed UTCTime, port-defined (ok or `MALFORMED`).
  Round 3 (2026-09-29) ran lane P7-code's 76 proposed cases through Java
  and the G1d module ([Java round 3][javar3]). Two answers are not
  recorded yet: a `signingTime` in month 13 verifies in the core, and
  Java answers `MALFORMED` because BouncyCastle refuses the UTCTime while
  it parses the envelope; a signer validity in month 13 is
  `INVALID_CERTIFICATE` in the core and `MALFORMED` in Java, for the same
  reason. An RSA leaf under ES256 is `INVALID_SIGNATURE` in the core and
  `INVALID_CERTIFICATE` in Java ("x5c[0] does not decode"); the probe's
  leaf carries a made-up 16,384-bit modulus, so the input tests key
  decoding as much as the algorithm mismatch.

  On 2026-10-01 the owner removed Java's own ASN.1 nesting walker
  (`Asn1Depth`), which refused a 33rd nested constructed value in the
  envelope, the payload, each attribute value and each x5c entry. Java's
  bound is now BouncyCastle's (`org.bouncycastle.asn1.max_cons_depth`,
  64 by default; it refuses the 65th constructed value, or the 66th when
  the innermost is empty, and the existing catch sites map its
  `ASN1Exception` to `MALFORMED`, `UNREADABLE_PAYLOAD` or
  `INVALID_CERTIFICATE`). Four reasons: the walker was a second ASN.1
  parser beside BouncyCastle; it had the recorded gap above at lengths
  of more than four octets; it only ever refused input BouncyCastle
  would have parsed, the direction that never weakens a verdict, on
  nesting Apple's receipts (9 deep) never reach; and BouncyCastle's
  property is read from `java.security` and the system properties on
  every parse, so a library cannot pin it from code and the walker
  only added a second bound. The core keeps 32. The seven 33-deep cases
  in the two rows above list both answers, and
  `tools/differential/recorded.json` names them under the group
  `nesting-between-33-and-bouncycastle`.

  The same day the core's JSON reader became `serde_json` (R40) and the
  core lost its three JSON bounds, which Java's `BoundedJson` kept. The
  rule above applies in the other direction: none of the five inputs is
  Apple's, each is genuinely signed, and the core accepts nothing
  unsigned, so the cases list both answers and
  `tools/differential/recorded.json` names them under the group
  `json-bounds-java-only`. On 2026-10-05 Java dropped `BoundedJson` for
  Jackson's default constraints (depth 1,000, names 50,000, numbers
  1,000), which the size caps make sufficient. The three inputs nested
  65 deep now read in both, so the group names only the member name and
  the integer.

  On 2026-12-08 the divergence gained an entry in the other direction
  (owner). serde_json 1.0.155 and later, the fix for RUSTSEC-2026-0649
  and -0650, refuse a RawValue whose text holds an object whose first
  key is serde_json's private marker, `"$serde_json::private::RawValue"`,
  written plainly or with `\u` escapes. The core reads every JWS header
  and payload and every endpoint body into RawValue members, so such a
  member now makes the document unreadable: `MALFORMED` for a header,
  `UNREADABLE_PAYLOAD` for a payload, 21002 at the endpoint. Java reads
  the key as any other. The core keeps serde_json current rather than
  stay on a release with open advisories, and it adds no reader of its
  own to read the key: replacing RawValue would move the depth and
  number rules the other cases pin. The key is serde_json's internal
  sentinel and no Apple document carries it, so the same rule applies
  as above: the core fails closed, each input is genuinely signed or
  carries a genuine receipt, and the three cases list both answers
  under the group `serde-json-rawvalue-marker`.
- **Java keeps no ASN.1 depth guard of its own** (owner, 2026-10-31). A
  receipt at the 3 MiB cap filled with nested SETs costs Java about
  480 ms warm at 59 levels against 33 ms for a genuine receipt at the cap
  (java/README.md, "Resource bounds"). A guard at the core's 32 would
  roughly halve that, but it needs one at each of the three parses Java
  makes before trust (the envelope, the payload read for the creation
  date, the JWS chain) and leaves the stack figures unchanged. If one is
  ever added, it refuses past 32 levels, counted as the core counts, at
  all three sites, so it adds no divergence and turns the 33-deep
  `oneOf` cases into single answers. Revisit when a BouncyCastle release
  moves its 64-level bound or a host measures this cost as an incident.
- **Neither implementation refuses an RSA public exponent of 1** (owner,
  2026-10-31). Under e = 1 any crafted PKCS#1 block is a valid
  signature, so a CA certificate on such a key would let its holder
  sign anything with no private key. Only a CA the pinned intermediate
  really signed gets that far, and issuing one takes the intermediate's
  private key, which can issue any certificate anyway. So Java and the
  core both accept that chain and agree. The worst-case test that
  claimed otherwise passed only when BouncyCastle refused its random
  modulus for a small prime factor, which is most draws but not all.
  It now crafts the CA's signature too: the attack with no key at all,
  refused under every modulus it tries. Refusing exponents below 3 would
  be a behavior change in both implementations with a shared case; Apple
  issues 65537.
- **A bag certificate with an untagged RSASSA-PSS label** (recorded
  2026-10-31, from the Rust port of the worst-case suites). The entry is
  a garbage-signed stranger whose signature label is RSASSA-PSS with its
  parameters in BouncyCastle's untagged form: a plain SEQUENCE of the
  hash, the MGF1 algorithm and two INTEGERs, without RFC 8017's
  `[0]` to `[3]` tags. Beside a genuine chain, Java refuses the whole
  receipt as `MALFORMED`, because BouncyCastle's certificate converter
  throws on those parameters
  (`WorstCaseLegacyDeepTest.nonstandardPssParameterFormsAreRefusedCleanlyAtTheBagDecode`).
  The core passes the entry over, since no pinned root vouches for it,
  and the receipt verifies. As the receipt's signer, the entry is refused
  by both: `MALFORMED` in Java and `UNTRUSTED_CHAIN` in the core. The
  difference runs the safe way: the core accepts nothing unsigned, and
  Java refuses a receipt whose signature is genuine because of unsigned
  packaging Apple never writes. Apple's chains carry no PSS labels. By
  the rule above it is recorded, not fixed.
  `rust/tests/worst_case_legacy_deep.rs` prints the core's verdict for
  the junk half, and no shared case pins it.

---

- **A caller's anchor with a non-RFC-5280 validity time** (recorded
  2026-11-04, not yet measured on the Java side). A custom trust anchor
  whose `notBefore` or `notAfter` decodes but breaks RFC 5280's fixed
  form (fractional seconds, a `+hhmm` offset) is accepted by the core at
  `init`, and every receipt and JWS under it is then refused:
  `INVALID_CERTIFICATE` on the receipt path, `UNTRUSTED_CHAIN` on the JWS
  path. OpenSSL raises `ERROR_IN_CERT_NOT_BEFORE/AFTER_FIELD` for such a
  time and `waived()` (`rust/openssl/src/path.rs`) does not waive it;
  `TrustAnchor` (`rust/src/roots.rs`) documents the requirement. Java
  takes any `X509Certificate` as an anchor and does not check its window,
  so it probably verifies such chains. Apple's roots are unaffected and
  the core fails closed; no shared case covers it yet. Settling it, by
  refusing the anchor at `init` in both implementations with a case, is
  one PR under the behaviour-change rule.

## R21. Security substrate: OpenSSL 4 with the CMS API

**Status: accepted** (owner, 2026-09-26). The adapter's clock import went
with R24 on 2026-09-28; nothing else changed.

**The owner's reasons:** the risk is code we write ourselves for generic
security protocols, and speed does not matter.

**Decision.**

- **CMS:** OpenSSL's CMS API with our own chain policy:
  `CMS_SignerInfo_cert_cmp`, `CMS_SignerInfo_verify` and
  `CMS_SignerInfo_verify_content`, never `CMS_verify`, and never a store
  built from anything but the pinned roots ([follow-up §3.2][followup]).
- **Chain:** `X509_verify_cert` over a store holding only the pinned
  roots, `X509_V_FLAG_PARTIAL_CHAIN`, the check time set to the signing
  instant, and our historical-time verify callback
  ([substrate bake-off §4][substrate]).
- **Receipt payload:** OpenSSL's declarative ASN.1 templates, a 14-line C
  file decoded with `ASN1_item_d2i` ([ASN.1 payload §2][payload]). No
  hand-written tag or length parsing remains.
- **Isolation:** `OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG)`, no
  default trust paths, `OPENSSL_CONFIG_DIR` set to a path that does not
  exist ([substrate bake-off §7][substrate]).
- **Deleted in Phase 1:** `asn1.rs`, `x509.rs`, `cms.rs`, `chain.rs`,
  `crypto.rs` (1,067 code lines), the RustCrypto dependencies, the public
  modules of those names, and the fuzz targets `parse-der`,
  `parse-certificate`, `parse-cms` ([ASN.1 payload §6][payload]).

**Options measured.**

| Option | What the evidence showed | Verdict |
|---|---|---|
| **OpenSSL 4.0.2, CMS API** | Same answers as its native build on 1,179 of 1,179 rows in 33 Wasm runs on 9 hosts ([CMS everywhere §2][cms]); Java-equal on 1,028 of 1,048 without a prescan ([ASN.1 payload §3][payload]) | **Chosen** |
| OpenSSL 4.0.2, PKCS7 API | Refuses Ed25519, RSA-PSS and SKI-identified SignerInfos Java accepts ([follow-up §3.1][followup]) | Replaced by the CMS API |
| AWS-LC 1.73.0 and 5.7.0 | Fastest natively, smaller, no randomness on Wasm; no CMS API, so Ed25519, RSA-PSS and SKI signers stay unsupported ([follow-up §3.3][followup]) | Not chosen |
| LibreSSL 4.3.2 | No `wasm32-wasip1` build; its CMS API refuses ECDSA-signed receipts ([substrate bake-off §13][substrate], [follow-up §3.3][followup]) | Not chosen |
| Pure Rust, the 0.6 core | 1,069 lines of our own ASN.1, CMS, X.509, path and crypto code; RustCrypto `der` refuses BER spellings ([substrate bake-off §10][substrate], [ASN.1 payload §5][payload]) | Not chosen: the hand-written code the owner wants gone |
| BoringSSL, wolfSSL, Botan, Mbed TLS, NSS, GnuTLS | Research only ([substrate bake-off §15][substrate]) | Not built |

**Numbers that matter.**

- Corpus: 1,179 rows (`cases` 153, `substrate` 193, `hostile` 811,
  `algorithms` 22), plus 5,000 mutants in the later rounds.
- Fuzzing with ASan and libFuzzer, OpenSSL instrumented, no finding in
  any campaign: 4 × 45 min, 28,983,241 executions
  ([follow-up §4.2][followup]); 2 × 45 min on the CMS path, 9.33 million
  ([CMS everywhere §4][cms]); 45 min without `asn1.rs`, 2,999,045
  ([ASN.1 payload §4][payload]).
- `unsafe`: the security path goes from 2,100 code lines with 0 `unsafe`
  and 0 C to 2,207 lines with 402 inside `unsafe` and 14 lines of C
  ([ASN.1 payload §6][payload]). The Phase 1 goals (owner, Q40 a,
  2026-09-26): rust-openssl's safe wrappers wherever they exist; each
  remaining raw call in one small safe function with a `// SAFETY:`
  comment; best effort, the missing CMS SignerInfo wrappers contributed
  upstream.
- Memory (owner, Q32 a): a hostile 3 MiB payload of tiny attributes peaks
  at 92 MiB in the template reader against 33 MiB for a tiny one; a whole
  such receipt at 145 MiB in Node against 67 MiB ([ASN.1 payload §2,
  §3][payload]). Accepted, bounded by the 3 MiB cap. The figure predates
  the header walk of the core review; the unsigned and signerless forms
  now peak near 16 MiB ([core review fixes][corefix]).

**Build.** Native: `openssl-src` 400.x through a one-line
`[patch.crates-io]` of `openssl-sys` 0.9.117's manifest, or
`OPENSSL_DIR`; the two gave identical rows ([CMS everywhere §1][cms]).
Wasm: OpenSSL compiled by wasi-sdk, through `OPENSSL_DIR`.

**Open items.**

1. `openssl-sys` and `openssl-src` 400.x: the patch applies only inside
   our workspace; a crates.io user of the core gets OpenSSL 3.x until
   upstream widens the requirement. **Closed 2026-12-25:** `openssl-sys`
   0.9.119 requires `openssl-src` ^400.0.1, and the patch and the vendored
   copy are gone. That range also takes 400.1.x (OpenSSL 4.1), so until
   item 2 is done `aprv-openssl` requires `openssl-src` `~400.0.3` beside
   it: Cargo keeps one 400.x in a graph, which holds a build without our
   lockfile to OpenSSL 4.0.x.
2. OpenSSL 4.1.0 final needs its own corpus run; the beta changed nothing
   ([follow-up §2][followup]).
3. Memory in workerd (128 MB isolate): Phase 4 measures it.

**Maintenance.** OpenSSL's advisories join RustSec. A fix in OpenSSL
means rebuilding one `aprv.wasm` and the server binaries, the full
cross-host run, and a release; that is a security bump of a shipped
dependency, which AGENTS.md's release budget counts as release-worthy.

---

## R22. Wasm first everywhere

**Status: accepted** (owner, 2026-09-28).

**Decision.** One canonical `aprv.wasm` is the only form in which the
Rust core ships. Each language runs it in a runtime it already has; where
none fits, `aprv-server` runs it in a separate process. By default no
native parser runs inside a caller's process (R32).

| Language | Host | Evidence |
|---|---|---|
| Java 11+ (`-wasm` artifact) | Endive 1.1.0 build-time compiler to JVM bytecode, no native code | [Endive][endive], [ABI v1][abi] |
| Java 8 (`-wasm` artifact) | `aprv-server` as a managed child, pure-Java client | [aprv-server §6][server] |
| Java 8+ (main artifact) | the pure-Java BouncyCastle implementation, unchanged | 0.7.0 |
| Node and every JS runtime | native WebAssembly through jco's generated bindings, a thin façade over them | [CMS everywhere §2][cms], [canonical ABI final][cabifinal] |
| Go | wazero | [CMS everywhere §2][cms] |
| Python | wasmtime-py, plain `.wasm` compiled at start, disk cache on (R27) | [Python wasmtime][pywt], [runtime options][pyopt], [final Python round][pyfinal] |
| Swift 6.3 | WasmKit 0.4.0 | [Swift WasmKit][swift] |
| Ruby 3.3 | the `wasmtime` gem, `gvl: false` | [Ruby][ruby] |
| .NET (netstandard2.0, net8+) | Wasmtime .NET | [.NET][dotnet] |
| PHP 8.2 | `aprv-server`: one-shot CLI per call by default, optional server URL (R29) | [aprv-server §5, §7][server] |
| Anything else, HTTP | `aprv-server` (binary, Docker image), or the C ABI | [aprv-server][server], [static musl][musl] |

**Why.** One build artifact carries every security decision to every
language, with one hash to check. Each host passed the corpus
byte-identically and the ABI tests (README.md). A memory-safety bug in
OpenSSL's parsing, reached by a hostile receipt, stays inside the guest's
linear memory instead of the caller's process ([aprv-server §10][server]).
The measured cost is speed, above the floor on every host (R4).

---

## R23. The canonical ABI and the instance model

**Status: accepted** (owner, 2026-09-29 for the ABI; 2026-09-28 for the
instance model, Q49 option d). Supersedes the ABI v1 export list of the
2026-09-28 record. Amended 2026-09-30: the WIT package version moves from
`1.0.0` to `0.1.0` (R36); done on 2026-10-01, and the export names below
carry it. Amended 2026-10-04: one form for the built-in roots in `init`'s
configuration (Q30, below). Amended 2026-11-04: `aprv-server`'s default
lifecycle is the pool (below).

**The ABI.** `aprv.wasm` exports its four operations through the
canonical ABI, the Component Model's calling convention, from one WIT
file (ARCHITECTURE.md §4):

```wit
init: func(config-json: list<u8>) -> string;
verify-receipt: func(now-ms: u64, receipt-base64: list<u8>) -> string;
verify-signed-data: func(now-ms: u64, jws: list<u8>) -> string;
verify-receipt-endpoint: func(env: u32, now-ms: u64, request-json: list<u8>) -> string;
import random-get: func(len: u32) -> list<u8>;
```

Inputs are bytes, so any input reaches the core and a non-UTF-8 JWS is
a value; outputs are the guest's own JSON. `env` is a `u32` the guest
matches, trapping on anything but 0 and 1. `now-ms` is a `u64` argument
on every verify call. A verify before `init`, and a second `init` after a
successful one, trap. The export names carry the package version
(`aprv:verifier/verify@0.1.0#init`), so a wrapper of another version
finds no export and fails at `create`. The WIT file is the contract and
CI diffs it against the built module. Output is aprv-wire JSON. Six
outcomes stay distinct: verified, verification failure, caller misuse,
ABI mismatch, trap or internal failure, server process failure.

**Why the canonical ABI rather than our own export list.** The owner's
reasons, in order:

1. It is a written rulebook rather than a convention of ours: the
   argument flattening, the return area, `cabi_realloc` and post-return
   are the Component Model's canonical ABI, specified and versioned, so a
   new host has a document to bind against and not a spike to read.
2. Hosts with a component runtime write no ABI code: jco on Node, Deno
   and Bun, Wasmtime `bindgen!` in `aprv-server`, wasmtime-py's typed
   API. Hosts without one call the same core exports by hand in 35 to 66
   lines (Endive 35, WasmKit 37, wazero 66), about what ABI v1's bridges
   cost.
3. Nothing about it needs the Component Model at run time: the core
   module stays core Wasm 2.0 on `wasm32-wasip1`, and the component is
   the same module wrapped by `wasm-tools component new` with no adapter,
   2,442 bytes larger, for the hosts that want it.
4. Typed exports replace operation numbers, a handle table and a byte
   prefix for `now_ms`, three conventions each wrapper would have had to
   get right by hand.

**Evidence.** Round 12 ran the interface with `string` inputs and an
`enum` on wazero, Endive, jco, wasmtime-py and a Rust host: PASS WITH
CAVEATS, 5,933 of 6,179 rows identical, the 246 differences all from the
interface (243 non-UTF-8 JWS rows that a WIT `string` cannot carry), and
wit-bindgen's release-mode lifts found to trust the caller
([canonical ABI][cabi]). Round 13 changed inputs to `list<u8>` and `env`
to `u32` and ran eight hosts: PASS, 6,176 rows identical on every host
plus the 3 intended differences (two `injected-clock` endpoint rows under
the 0.7 `now-ms` rule, one `init` refusal of a root that is not a
certificate), 0 traps, every misuse trapping on every host, trap
isolation holding, and `aprv-server`'s runtime-only Wasmtime loading an
embedded precompiled component in 14 ms to the first result, the same as
the core module ([canonical ABI final][cabifinal]). Size +0.47% stripped;
start-up within noise except jco's glue at +8%.

**Findings carried into the plan** ([canonical ABI final][cabifinal]):
generated bindings do not range-check the `u32` (the wrapper's
`Environment` type keeps callers on 0 and 1; the guest traps otherwise);
wasmtime-py 49.0.0 lowers `list<u8>` byte by byte, so Python calls the
core exports by hand (ARCHITECTURE.md §7.2); a precompiled Wasmtime file
records the engine's Wasm features and a mismatch is refused at load
(§7.7); component runtimes refuse a trapped instance while hand-rolled
hosts must discard it; a double post-return is silent on hand-rolled
hosts, so no wrapper exposes a result pointer; Deno needs
`--allow-env=JCO_DEBUG` for jco's glue.

**The instance model.** `Verifier.create(config)` owns a small pool; each
new instance gets `init` once, so the roots are parsed once per instance;
one instance serves one call at a time; a trapped instance is discarded
with everything in it; instances die with the `Verifier`; no handles,
nothing to free. Node: one instance. `aprv-server`: a fresh instance and
`init` per request by default. Phase 1 measures `init`; if it exceeds 10%
of a call, the server's default flips to `--lifecycle pool`.

**Amended 2026-10-04 (owner, Q30): one form for the built-in roots.**

- **Decision:** `{}`, with `roots` left out, is the one spelling of the
  three built-in Apple roots in `init`'s configuration, and every wrapper
  sends it. An empty `roots` list is refused:
  `{"ok":false,"message":"roots must not be empty"}`, the message the
  core's `Config` gives an empty root set. No bytes at all still mean the
  built-in roots, as the WIT's comment says.
- **Before:** the module read an empty list, `{}` and no bytes alike as
  the built-in roots, and the wrappers split: Node, Python, Ruby, Swift
  and Go sent `{"roots":[]}`; .NET, the Java `-wasm` artifact and
  `aprv-server` sent `{}`, and `aprv-server` already refused an empty
  list on its managed roots line.
- **Why:** fail loud. A list is the form a caller's own roots take, so an
  empty one is a root set that came up empty; read as the Apple roots,
  that mistake passed silently. Refused, it fails at `create`, and a
  verifier with no roots cannot exist, as in the Rust crate.
- **No caller sees a change.** Every package already refuses a caller's
  empty root list at `create`, before the module is reached; the module's
  refusal is a second line behind it. `fixtures/cases.json` does not
  change. The WIT does not change, so the ABI version stays;
  `init-config.schema.json` states the refusal (`minItems: 1`).

**Amended 2026-11-04: `aprv-server` pools by default.**

- **Decision:** the instance model's 10% rule was met and applied.
  Phase 1 measured `init` at 2.3 to 3.7 ms and a fresh instance at 1.45
  to 4 times a pooled call (docs/evidence/2026-09-29-init-cost.md), and
  OD-15 (STATUS.md, 2026-09-29) made `--lifecycle pool` the default,
  which `aprv serve` has shipped since. This record, R31,
  ARCHITECTURE.md and both threat models still described the fresh
  default until this amendment.
- **What the default isolates:** the pool keeps at most one instance per
  worker and serves one request at a time on each; an instance that
  trapped or broke the interface is destroyed. An instance that answered
  normally serves later requests, so a hostile input that took control
  of an instance without trapping carries its state into the requests
  that instance serves next, as in the in-process pools.
- **Per-request isolation:** `aprv serve --lifecycle fresh` gives every
  request a new store, instance and `init`, so nothing from one input
  reaches the next request.

**Options rejected** (table at the end): ABI v1's `aprv_call` with
operation numbers and result handles; `now_ms` as an 8-byte prefix; one
generic `call(op, ...)` export; WIT `string` inputs and a WIT `enum`;
WASI 0.2 as the build target; memory64; DER input; Protobuf, CBOR or
FlatBuffers as the encoding.

---

## R24. Time: `now_ms` per call, no clock import

**Status: accepted** (owner, 2026-09-28; Q51 option b). Supersedes R10.

- The wrapper reads its `Config` clock once per call and passes the value
  as `now_ms`. The core uses it for the chain instant when the receipt or
  JWS carries no usable date, and for `request_date` (the 0.7 rule).
- The module therefore imports only `random-get`; the clock import
  goes. The guest defines the C clock symbol `wasi-none.c` calls to
  return the call's `now-ms` ([canonical ABI][cabi]).
- No public per-call `now`: 0.7 dropped it ([0.7 API][api07], Dropped).
  The ABI carries `now-ms: u64` on every verify call anyway, so an
  override later is additive.

**Amended 2026-11-03** (owner). The Rust core
takes a per-call time.

- **Decision:** the core's `Verifier` gains `verify_receipt_at`,
  `verify_signed_data_at` and `verify_receipt_endpoint_at`, with
  `_bytes` variants, each taking `now_ms` and never reading the
  `Config` clock. The `Config` clock stays, so the Rust API keeps the
  shape the other eight packages share.
- **Why:** it matches the WIT, whose verify exports take `now-ms` per
  call. `aprv-surface` used to set a thread-local before each call for a
  `Config` clock closure to read back; it now calls the `_at` methods,
  and the thread-local is gone.
- **One implementation.** Both forms run one internal function per
  operation, which takes how to get the time, not the time: the
  `Config` clock, or a closure returning `now_ms`. The clock is still
  read at most once, and only for a receipt or JWS with no usable
  signing date and for the endpoint's `request_date`; verdicts, messages
  and the wire answers are unchanged.

---

## R25. Java: two artifacts, both Java 8, and the Engine API

**Status: accepted** (owner, 2026-09-28). Supersedes R18.

- **`apple-purchase-receipt-verifier`** (main): pure Java over
  BouncyCastle, Java 8+, the independent implementation. Kept and
  maintained; its deprecation is decided later.
- **`apple-purchase-receipt-verifier-wasm`**: Java 8+, the same package
  and class names, `Config` exactly 0.7's. Its engine is Endive in-process
  on Java 11+ and the `aprv-server` managed child on Java 8 by default.
  A classpath guard refuses both artifacts at once.
- **Engine choice** is programmatic and explicit, with no system
  properties and no environment variables of ours:
  `Verifier.create(config)` chooses by JVM version;
  `Verifier.create(config, Engine.endive())`;
  `Verifier.create(config, Engine.server(ServerSource...).cacheDirectory(path))`.
  `ServerSource` is `url(uri, token)`, `executable(path)`, `maven()`,
  `github()` or `download(url, sha256)`. The user owns the order, the
  first source that works wins, and `Engine.server()` with no sources
  means `[maven, github]`. Java 11+ may choose the server engine too.
- **Managed mode** (tested on Temurin 8): loopback `127.0.0.1:0`, a 256-bit
  token over stdin, supervised, restarted at most 10 times a minute, gone
  when the JVM is. `noexec` directories use `url` or `executable`
  ([aprv-server §6][server]).
- **Why two artifactIds:** a classifier jar cannot replace the main jar,
  since it shares the artifact's POM and dependencies.
- **CI:** the shared cases against the main artifact and against both engines
  of `-wasm`; the `java-runtime-8` leg runs the server engine on real
  Corretto 8 (on Temurin 8 until 2026-12-31; owner). The reason first given
  here, that Temurin 8 builds end in late 2026, was wrong: Adoptium lists
  them until at least December 2032.
- **Rejected for Java 8,** with measured reasons in the rejected table:
  every in-process native binding (over JNA, JNI or FFM), the other JVM
  Wasm runtimes (wasmtime4j, wasmtime-java, Chicory's runtime compiler and
  interpreter, GraalWasm), `memfd` execution, and a frozen 0.7 jar as the
  only oracle.

The spike's client resolved its server through system properties and
environment variables (`-Daprv.server.url`, `APRV_SERVER_URL`,
[aprv-server §6][server]); the `Engine` API replaces them.

**Amended 2026-10-02 (owner, Q11): one source for the shared classes.**
Nine public classes were byte-identical in the two artifacts:
`ReceiptPayload`, `InAppPurchase`, `VerificationResult`, `ClasspathGuard`,
`Environment`, `AppleStatus`, `Reason`, `JsonPayload` and `RawAttributes`.
They live once, in `java/src/shared/java`, and both poms add that
directory as a source root (`build-helper-maven-plugin`). It is a source
directory and not a Maven module, so it publishes no artifact and spends
nothing of the Central budget. It sits under `java/` because spotless
reads only below a pom's own directory, and `java/pom.xml`'s spotless is
the one CI runs. Both jars hold the same class files, byte for byte, as
before the move. A class that differs between the artifacts in any way
(`Version`, `AppleRootCerts`, `Verifier`, `package-info`) keeps one copy
in each. `Config` and `Failure` differed only in Javadoc and joined the
shared directory on 2026-10-03, with Javadoc true for both engines; what
each engine's runtime probe checks moved to its own `Verifier.create`.

---

## R26. Server binaries on Maven Central

**Status: accepted** (owner, 2026-09-28; Q44).

- **Decision:** classifier jars of the static musl `aprv-server` for
  `linux-x86_64` and `linux-aarch64`, attached to the `-wasm` artifact
  and found by `ServerSource.maven()`. macOS and Windows binaries come
  from GitHub Releases (`ServerSource.github()`).
- **Evidence:** the static binaries gzip to 3,656,734 B (x86_64) and
  3,390,574 B (aarch64) ([static musl §1][musl]). With the `-wasm` jar,
  1,762,214 B in the Endive spike ([Endive §4][endive]), that is about
  8.8 MB per release, before the main artifact's own jars (not
  re-measured).
- **Budget:** Maven Central allows 7 releases, about 80 MB and about 1,000
  files per calendar month (AGENTS.md). At about 9 MB per release the
  release count binds first. The 2026-09-26 server note found that six
  platforms in the jar would cost about 21.5 MB per release and allow 3 a
  month ([aprv-server §10][server]); two Linux classifiers stay well
  inside.
- **As built (2026-11-04):** the release writes only the two Linux
  hashes into the jar's `SHA256SUMS`, so `github()` has no pin for a
  macOS or Windows asset and fails there. Pinning all six costs no jar
  size, since the binaries stay on the release; it is a ROADMAP item.

---

## R27. Python runtime and compiled code

**Status: accepted** (owner, 2026-09-28; Q52 option a, Q45/Q53 option a).

- **Runtime:** wasmtime-py, at or above the current major, with no pin to
  one major.
- **Compiled code:** the plain `.wasm`, compiled at start: 934 ms on 4 CPUs
  and 2,923 ms on one ([runtime options][pyopt]).
- **Cache:** Wasmtime's `Config.cache`, on by default; silently off when
  the cache directory is read-only; its path overridable by an
  environment variable. A warm start took 95 ms ([runtime options][pyopt]).
  THREAT-MODEL.md §8 has the directory rules.
- **Amended 2026-10-04 (owner, Q27): the cache's default directory comes
  from platformdirs**, `user_cache_dir()` plus `wasmtime`, instead of
  platform logic written by hand. Every check that makes the directory
  safe stays in the package. The floor is 4.12.0, the oldest release that
  names this directory as every newer one does: it honours an absolute
  `XDG_CACHE_HOME` on macOS too (4.6.0), ignores a relative one (4.11.8)
  and raises when no home directory resolves (4.12.0)
  ([platformdirs floor][pydirs]). It still returns a relative path for a
  relative `HOME`, so the package keeps its own check that the directory
  is absolute, and any exception from platformdirs turns the cache off
  rather than reaching the caller. Python's runtime dependencies are now
  the Wasm runtime plus platformdirs (SECURITY.md). Three defaults moved:
  an absolute `XDG_CACHE_HOME` now holds the cache on macOS as on Linux; a
  relative one falls back to the platform default instead of turning the
  cache off; and an empty `HOME` resolves through the password database
  instead of putting the cache under `/.cache` (`/Library/Caches` on
  macOS).
- **Lambda** pays the compile per new container, about 3 s on one vCPU;
  the README documents it.
- **Winch** is a later improvement, once wasmtime-py exposes it: 468 ms
  and 834 ms to the first result, half the speed ([runtime options][pyopt]).
- **Rejected,** in the table: a precompiled `.cwasm` in the wheel (62 to
  72 ms, but pinned to one Wasmtime major), Wasmi with our own cdylib as
  the default, Wasmi's C API, WAMR in every mode, Pulley, pywasm,
  wasmer-python, pywasm3, WasmEdge and Extism.

Round 11 recommended Wasmi 2.0 behind our own cdylib and named the
precompiled `.cwasm` the runner-up ([final Python round][pyfinal]); the
owner chose neither.

---

## R28. Python platforms without a wasmtime-py wheel

**Status: accepted** (owner, 2026-09-28; Q54).

- **Decision:** on a platform wasmtime-py ships no wheel for, installing
  the package fails with a clear message that points to `aprv-server` or
  the C ABI. The floor is Python 3.10.
- **Evidence:** wasmtime-py 49.0.0 ships wheels for x86_64 and aarch64 on
  manylinux, musllinux, macOS and Windows, plus Android. Of the 19 wheel
  tags R12 planned, 11 have none: manylinux armv7l, i686, ppc64le, s390x
  and riscv64; `linux_armv6l`; musllinux armv7l, i686, ppc64le and
  riscv64; win32 ([Python wasmtime][pywt]).
- **The mechanism** is Phase 5's: today pip installs wasmtime-py's
  `py3-none-any` wheel there, which holds only a Windows DLL, and the
  failure comes at `import wasmtime` ([Python wasmtime][pywt]).

---

## R29. PHP

**Status: accepted** (owner, 2026-09-28).

- The PHP 8.2 package calls the one-shot `aprv` CLI per call by default,
  or a server URL the user configures.
- An `aprv install` command downloads the binary from GitHub Releases and
  checks it against a pinned SHA-256; nothing downloads at request time.
- **Evidence:** 11.6 ms per g5 through the CLI and 3.56 ms over HTTP; a
  200-row corpus slice identical to Node on both ([aprv-server §7][server]).
  A static musl CLI with `cli-fast-exit` exits in 15.2 ms
  ([static musl §3][musl]).
- Packagist publishes from the root `composer.json` once the owner
  submits the repository (BOOTSTRAP.md).

---

## R30. Floors

**Status: accepted** (owner, 2026-09-28; Q54). Amended 2026-09-30: the
policy and Go's floor, below; 2026-10-31: Python's floor.

Java 8 (both artifacts); Python 3.10; Swift 6.3 with macOS 15 and iOS 18;
Ruby 3.3; .NET netstandard2.0, tested on net8+; Node 20; Go as today; PHP
8.2. SUPPORT-MATRIX.md lists what each floor rests on. Two moves against
0.7.0: Swift from 6.1 and macOS 13 to 6.3 and macOS 15, because WasmKit
0.4.0 declares them ([Swift WasmKit][swift]); and the Java 8 CI leg moves
from Temurin to Zulu or Corretto (Corretto since 2026-12-31). Go moved
from 1.22 to 1.25 on 2026-09-30 (owner), because wazero 1.12 needs it.

**2026-09-30 (owner).** A floor moves only when a dependency, a security
fix or CI forces it; a new language line or a vendor's end of support
does not move it. Go moves from 1.22 to 1.25, because wazero 1.12 needs
1.25 and the 1.22 floor held wazero at 1.9.0. Node 20, Python 3.10, PHP
8.2, Ruby 3.3, .NET 8 (netstandard2.0), Swift 6.3 and Java 8 stay. The
Go change (the `go` directive, wazero and the CI legs) landed with the
dependency sweep (#204).

**2026-10-31 (owner).** Python moves from 3.10 to 3.11. platformdirs, one
of the package's two runtime dependencies, needs 3.11 from 4.13, so the
3.10 floor held it at 4.12; CPython 3.10's support had also ended. The
`python` and `python-musl` matrices drop their 3.10 legs, and the
install-failure and post-publish smoke jobs move to 3.11.

---

## R31. aprv-server: build and lifecycle

**Status: accepted** (owner, 2026-09-28).

- **Build:** Rust, axum and tokio; Wasmtime 49 runtime-only with the
  module precompiled to a Cranelift `.cwasm` for an explicit baseline
  target and embedded. Runtime-only starts in 9.8 ms instead of 900 ms and
  idles at 20.7 MiB instead of 115.6 MiB ([aprv-server §2][server]).
- **Linux:** fully static musl for x86_64 and aarch64 with musl's own
  malloc, tested from an empty chroot and on Alpine; 6 to 8% slower than
  glibc ([static musl][musl]). The one-shot CLI carries `cli-fast-exit`
  (the runtime in `ManuallyDrop`), which removes a 55 ms libunwind
  teardown.
- **Lifecycle:** a fresh instance per request, with `--lifecycle pool` as
  the flag R23's `init` measurement may make the default. Amended
  2026-11-04: the measurement made it the default (OD-15), and
  `--lifecycle fresh` keeps the per-request instance (R23, amended
  2026-11-04).
- **Surface:** managed mode, the CLI (`aprv verify-receipt |
  verify-signed-data | verify-receipt-endpoint <env>`, stdin to stdout,
  exit codes 0, 3 and 70, about 12 ms per process), HTTP; binds `127.0.0.1`
  unless `APRV_LISTEN` says otherwise; a token; a 3 MiB body cap answered
  with 413 (since 2026-10-02 the 413 carries the module's own answer and
  exit 3 prints it; R34); `StoreLimits` of 256 MiB.
- **Docker:** a multi-stage, distroless, non-root image on GHCR, and on
  Docker Hub after the owner creates the namespace and token.
- **Open: exotic CPUs** where Wasmtime has no compiler (ppc64le,
  loongarch64 and others). Pulley ran 4.6 JWS per second and Wasmi 2.0
  12.5 ([execution modes][modes]). Not decided.

---

## R32. The isolation invariant

**Status: accepted** (owner, 2026-09-28).

Every shipped host puts at least one isolation boundary between a hostile
receipt and the caller's process: a Wasm sandbox in process (classes A, B
and C) or a separate process (class D), which in `aprv-server` also runs
the Wasm sandbox. Native in-process verification (class E) is not
shipped: the C ABI is for users who choose it. THREAT-MODEL.md defines the
classes and classifies every host.

---

## R33. The maintained Java implementation is the live differential oracle

**Status: accepted** (owner, 2026-09-28). Supersedes R8.

- **Decision:** the 0.7 Java implementation stays in the repository,
  maintained. CI runs it and the Rust core over the shared cases on every
  change to an implementation or to the cases, and the differential job
  runs the full corpus through both nightly. Its differences go to R20.
- **The one-product rule, restated for the plan** (AGENTS.md's "Behavior
  changes" section changes to this text in Phase 7): a verification
  behaviour change touches the Rust core, the Java implementation and
  `fixtures/` in the same PR. The shared cases keep them in step, and every
  host runs all of them as one test each.
- **Why not the frozen jar of R8:** a frozen jar answers differently
  wherever the core changes on purpose, so every intended change becomes
  a recorded divergence; a maintained implementation changes with the
  contract.

---

## R34. Standards adopted for 0.8.0

**Status: accepted** (owner, 2026-09-29: "all of them").

Each is a published standard with tooling that checks it, chosen so a
consumer or auditor reads a document they already know instead of one of
ours. None changes a verdict. Where each lands is in MIGRATION.md.

| Standard | Where | What it replaces | Checked by |
|---|---|---|---|
| The canonical ABI over WIT (Component Model) | `aprv.wasm`'s exports (R23) | ABI v1's own export list | `wasm-tools component wit` diffed against the file |
| JSON Schema 2020-12 | the three wire shapes of `aprv-wire`: the verify-receipt result, the verify-signed-data result, `init`'s configuration and answer; the endpoint response is Apple's format and keeps 0.7's description | prose in `0.7-api.md` alone | every corpus answer from the core, the C ABI and `aprv.wasm` validated in CI |
| OpenAPI 3.1 | `aprv-server`'s HTTP API, referencing the schemas above; 3.1 because it takes JSON Schema 2020-12 unchanged, and every generator and linter in use supports it, PHP's included | the route list in the evidence note | Spectral (lint) and Schemathesis (property tests against the running server) in the `aprv-server` job |
| RFC 9457 Problem Details | `aprv-server`'s non-result errors: 400, 401, 404, 405, 500 `WASM_TRAP`, `ABI_ERROR`, `INTERNAL_ERROR`, as `application/problem+json` with the code in a `code` member; verification results stay HTTP 200 with the module's JSON, and a body over the cap is HTTP 413 with the module's JSON (amended 2026-10-02, below) | ad hoc error bodies | the OpenAPI document and Schemathesis |
| SLSA build provenance | every release artifact: `aprv.wasm`, the component, the server binaries, the classifier jars, the image | the "build-provenance attestation" already planned, now named by its level and format | `gh attestation verify` in the post-publish smoke |
| CycloneDX SBOM | one per artifact, from `cargo cyclonedx` plus the components Cargo cannot see, named by version and hash: OpenSSL, wasi-sdk and wasi-libc, rustc, Wasmtime (server), Endive (Java) | the licence texts alone | the SBOM attested with the artifact; a script checks it names the pinned versions |
| Reproducible build | `tools/reproduce-wasm.sh`: rebuild `aprv.wasm` from a tag in the pinned toolchain and compare the hash; the same for the server binaries where the platform allows | THREAT-MODEL.md §4's "paths remapped so a second build can reproduce the hash" as a claim | run once in the release job against its own artifact; documented for anyone to rerun |
| OCI image annotations | `org.opencontainers.image.source`, `.revision`, `.version`, `.licenses`, `.description` on the Docker image | none | inspected in the image smoke |
| cbindgen | the C ABI's header, generated from the source | a hand-maintained header | regenerated and diffed in `rust-ffi`, as today |
| `wasi:random/random@0.2` | the module's one import, if Phase 1 confirms `get-random-bytes` can replace our `host.random-get` without a size or speed cost; a WASI 0.2 host then supplies it with no code of ours | our own `host` interface | the import list check either way |

**Amended 2026-10-02** (owner; Q12). The size refusal comes from the
module; HTTP 413 stays.

- **Decision:** `aprv-server` no longer answers a body over 3,145,728
  bytes with a `PAYLOAD_TOO_LARGE` problem of its own. It hands the module
  the body's first 3,145,729 bytes, as every Wasm host cuts an input, and
  sends the module's answer (`TOO_LARGE`, or `{"status":21002}` at the
  endpoint) as the 413's `application/json` body, with the 200's schema.
  A body announced over 16 MiB (`Content-Length`) is read only to
  3,145,729 bytes, answered, and the connection closed, and so is one that
  streams past 16 MiB; one between the cap and 16 MiB is read and
  discarded to its end, so the client sees the answer rather than a reset
  and keeps its connection. The CLI feeds the
  module the same bytes, prints its answer, and keeps exit status 3 so a
  script can still tell the input was over the cap.
- **Why:** with the refusal made by the server, the Java `-wasm` server
  engine and PHP had to forge the core's answer to a 413 or an exit 3,
  copying its messages and caps into wrapper code, which the
  one-implementation rule forbids. Now both read a 413 or an exit 3 as
  they read a 200 or an exit 0, and the cap's wording lives in the module
  alone.
- **Compatibility:** a client of an older server gets a problem document
  with its 413, which these clients now report as a server problem
  (`INTERNAL_ERROR`, 21009 at the endpoint) instead of `TOO_LARGE`. The
  Java and PHP packages pin the server binary they start, so only a
  caller who points them at a server of their own, older than this
  change, sees that.

**Considered and not adopted.** JCS (RFC 8785, JSON canonicalisation):
the 0.7 contract compares JSON by value (`cases.json`), the endpoint
answer is Apple's bytes, and no signature is computed over our JSON, so
canonical form buys nothing here; recorded so it is not proposed again.

---

## R35. The parity corpus: a release asset, pinned in git

**Status: accepted** (owner, 2026-09-29). Replaces the repository
variables of OD-05 (STATUS.md).

- **Where it lives:** a GitHub Release of this repository, tag
  `corpus-2026-09-29` (a pre-release), file `corpus-2026-09-29.tar.gz`,
  28,591,520 B, SHA-256
  `89b599c52f0448dae22298972db5841a795991edf52df520bea7c545774b956d`.
  Its layout is the one `.github/CI-NOTES.md` describes for the nightly
  `corpus` job.
- **What is in it:** rows generated from `fixtures/` and the test keys
  only. It holds no production receipt.
- **The pin:** `fixtures/corpus.json` names the asset's URL and SHA-256,
  and `nightly.yml` reads it and checks the hash before it unpacks
  anything. The repository variables `APRV_CORPUS_URL` and
  `APRV_CORPUS_SHA256` go. #200, merged on 2026-09-30 (86ff162),
  introduced the file and the workflow change.
- **What follows:** the pin changes through a reviewed commit, like any
  other file, and `git log` shows which archive each nightly used. The
  rows belong to one module, so a release that changes the module needs
  a new archive under a new tag and a new pin.
- **What the nightly runs against it:** rows only (owner, Q132 c,
  2026-10-13, merged as #361). The rows still belong to the archive's
  module, and the parity they prove is the wrappers' over that module;
  every host's corpus script compares rows and nothing else. The test
  suites, the shared cases, the smokes and the benchmarks run in
  `ci.yml` against the module built from each commit. The archive holds
  the last release's module, which predates every core and shared-case
  change made since, so a suite run there fails on exactly those
  changes: run 38309656789 failed on 7 of 8 hosts for
  `receipt/accept-a-path-of-seven` after #355 dropped the core's
  path-length bound. The rest of this record is unchanged.
- **Who refreshes it:** the release PR (owner, 2026-10-17, after 0.12.0
  left the pin on 0.11.0's archive and every nightly corpus leg red).
  `release-please.yml` builds the archive for the module the release
  branch builds (`release-branch-corpus`, `tools/build-corpus.sh`),
  publishes it as a prerelease named `corpus-<version>-<first 8 hex
  digits of the module's SHA-256>`, and commits the new pin in
  `fixtures/corpus.json` beside the module pins, so main never pins an
  archive of another module. The pin gains a `module` field, the
  archive's `aprv.wasm` SHA-256. A flipped `verified` or `status` still
  stops the refresh; the module pins go in regardless, the nightly then
  fails on its first step, and `refresh-corpus.yml`, run by hand with the
  release tag, is the fallback. Archives an earlier build of the same
  release branch published for another module are deleted.
- **The nightly tests `main`** (owner, 2026-11-02). Superseding the
  refresh above. Rows that belong to the last release's module made the
  nightly test the release, not `main`, and failed it on its first step
  whenever `main` moved the module between releases: the pending ABI
  0.2.0 (#493) would have kept it red until the next release. Now the
  archive is only the inputs: `fixtures/corpus.json` pins the calls
  (URL and SHA-256; no `module` field), and their provenance is in
  `fixtures/README.md`. The nightly builds `aprv.wasm`, the component and
  `aprv.wit` from the commit with `ci.yml`'s steps
  (`.github/actions/build-module`), derives the module's rows from the
  calls with the trap host, twice and identical (`tools/corpus.sh`), and
  runs the eight hosts over that G1 directory; `same.py` moved into the
  repository as `tools/corpus-same.py`. A module or ABI change on `main`
  therefore no longer turns the nightly red. Its `corpus-verdicts` job
  compares the rows with those of the last release's module (from that
  release's assets, checked against its `SHA256SUMS`, run by its tag's
  trap host) and reports a flipped `verified` or `status` as a warning,
  since `main` may change a verdict on purpose. Release parity stays on
  the release branch: `release-branch-corpus` makes the same comparison
  for the release branch's module and fails on a flip. It publishes
  nothing and commits nothing, so no release moves the pin;
  `refresh-corpus.yml` and `tools/build-corpus.sh` are gone. The pin
  changes only when the calls do, through a reviewed PR with the pin
  `corpus-calls.yml` prints after it repacks the pinned calls into a
  calls-only prerelease.
- **Later, perhaps:** a separate corpus repository. Nothing is decided.

---

## R36. The public API in 0.8, and the WIT package version

**Status: accepted** (owner, 2026-09-30). The WIT package version item
is done (2026-10-01). The items still open are in ROADMAP.md, "Decisions
of 2026-09-29 and 30"; R39 and R41 settled the API items listed there
(2026-10-01), all but Node's two factory names.

- **The shape stays as 0.7 defined it** in all nine packages
  ([0.7 API][api07]): `Verifier.create(Config)`, `verifyReceipt(base64)`,
  `verifySignedData(jws)`, `verifyReceiptEndpoint(env, json)`, and a
  result with `verified`, `payload` and `failure`.
- **Settled:** Java keeps `runtimeProbe`. Roots keep the language's own
  certificate type where it has one (Java, .NET and Go) and are bytes
  elsewhere; the one-implementation allowlist already names the .NET and
  Go types (OD-04, STATUS.md).
  Java's `Environment.value()` becomes public (done 2026-10-14).
- **The WIT package version moves from `aprv:verifier@1.0.0` to
  `aprv:verifier@0.1.0`,** because the product is pre-1.0. The export
  names carry the version (R23), so this renames the ABI: the WIT file,
  the guest, every binding and wrapper, and the `abi` string
  `aprv-server` reports move in one pull request. The Go and Swift CI
  jobs test the module the same run builds, so the committed copies in
  `go/` and `swift/` can keep the old names until the release refreshes
  them (R14). **Done 2026-10-01.**
- **Later, not in 0.8.0:** an optional `expect {bundleId, environment}`
  argument on the verify calls. The core would check it and answer a
  mismatch as a verdict. Today every README leaves that check to the
  caller.

---

## R37. Fuzz findings and supply-chain scoring

**Status: accepted** (owner, 2026-09-30). Wired 2026-10-01, waiting on
the owner's key and secrets: the nightly sealing and notice, the
Scorecard workflow and the OSS-Fuzz draft are in the repository, and
BOOTSTRAP.md lists the three owner actions.

- **OSS-Fuzz:** apply with the six existing targets (`rust/fuzz`: five
  targets over the core and the C ABI, and `abi-call` over the module's
  exports).
- **Nightly findings:** the job encrypts any finding to the owner's age
  or PGP public key and sends a notice through a Telegram bot. The public
  log shows only the target name and a hash. This answers lane D's
  hand-back (STATUS.md): the repository is public, so an auto-opened
  issue would disclose a memory-safety crash.
- **OpenSSF Scorecard** joins the checks.
- **Attestation is unchanged:** SLSA provenance and a CycloneDX SBOM per
  artifact (R34).
- BOOTSTRAP.md lists the owner's one-time actions: the public key, the
  bot and its secret, and the OSS-Fuzz project submission.
- **As wired (2026-10-01):**
  - The nightly `rust-fuzz-openssl` job runs each target with its output
    in a file on the runner. A finding prints the target and the
    input's SHA-256; `.github/scripts/fuzz-finding.sh` seals the input
    and the fuzzer's report with age (v1.3.2, pinned by SHA-256) to
    `.github/fuzz/findings-recipient.txt` and the job uploads the sealed
    file for 30 days. Without that file nothing is uploaded. Telegram
    gets the repository, target, hash and run URL when
    `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are set. The run fails
    in every case.
  - age only, no PGP path: one pinned binary, and age also takes an SSH
    public key.
  - Scorecard runs weekly and on pushes to `main` with
    `publish_results`, and uploads its SARIF to code scanning.
  - The OSS-Fuzz draft in `docs/oss-fuzz/` builds five targets.
    `abi-call` reads the module from `APRV_WASM` and compiles it on its
    first input (86 s instrumented), which OSS-Fuzz's runner cannot
    supply or wait for; it joins after a harness change. OSS-Fuzz's Rust
    support is AddressSanitizer only.
  - Closed 2026-10-01: the eight per-push fuzz jobs in ci.yml
    (`go-fuzz`, `rust-fuzz`, `dotnet-fuzz`, `php-fuzz`, `ruby-fuzz`,
    `python-fuzz`, `swift-fuzz`, `java-fuzz`) handle a finding as the
    nightly job does. `.github/scripts/fuzz-quiet.sh` (an inline loop in
    `go-fuzz`) runs each target with its output in a file, and a
    separate failure step holding the
    Telegram secrets runs `fuzz-report.sh`, which hands each failed
    target to `fuzz-finding.sh`; only the sealed files are uploaded, as
    `fuzz-findings-sealed-<job>`.

---

## R38. Calendar and US Pacific time from `jiff`

**Status: accepted** (owner, 2026-10-01; option B the same day).

- The core takes its calendar and the `America/Los_Angeles` offset behind
  every `_pst` date from `jiff` 0.2 (`default-features = false`, feature
  `static`). `jiff::tz::get!` compiles that one zone into the binary from
  `jiff-tzdb`'s copy of the IANA database; nothing reads
  `/usr/share/zoneinfo` at run time, and the module carries no database.
- Reason: the project does not maintain calendar code. The hand-written
  rules (a 1918-1966 table, closed-form rules from 1967 and the civil-date
  arithmetic) were the one part of the core that encoded law rather than
  Apple's policy; a change in US daylight-saving law is now a dependency
  bump and a module rebuild.
- jiff's answers are taken as they are. Before 1883-11-18T20:00:00Z the
  database gives local mean time, −07:52:58, where the hand-written code
  answered PST; Java's `ZoneId` gives the same local mean time, so the
  core now agrees with Java there and R20 gains nothing for it.
- The renderings cover jiff's first instant (-9999-01-02T01:59:59Z) to the
  receipt grammar's last second, 9999-12-31T23:59:59Z. jiff's last
  timestamp is 26 hours earlier, 9999-12-30T22:00:00Z; the seconds past it
  are carried in the UTC offset jiff renders with (jiff allows offsets to
  ±25:59:59 for this), and their Pacific offset is the one at jiff's last
  second, which is exact because the zone's rule puts all of 9999-12-30 and
  -31 in PST. No 400-year cycle arithmetic.
- A clock outside that range is broken: the endpoint answers it with its
  INTERNAL_ERROR body, `{"status":21009}`, as it answers a clock that
  panics (R20 row). Every receipt date `parse_receipt_date` accepts
  renders, so only `request_date` can reach that answer.
- What stays in `rust/src/datetime.rs`: the receipt-date grammar, checked
  byte by byte, since it is the contract with Java and `jiff`'s parsers
  accept more. Since Q68 (2026-10-06) that grammar is RFC 3339's
  `date-time` (R20). Within the range above the renderings are byte-identical to
  the hand-written code from 1883-11-18 on: 0 disagreements at 182,918,657
  instants (`rust/tests/datetime.rs`).
- The civil fields are printed with `format!`, as jiff's own
  `%Y-%m-%d %H:%M:%S` prints them (a test holds the two equal over the
  whole year range); `strftime` itself would add 236,960 bytes to the
  module.
- Cost: `aprv.wasm` +48,736 bytes (2,764,700 to 2,813,436; gzip +9,752).
  `jiff` and `jiff-core` link; `jiff-static` and `jiff-tzdb` run at build
  time only. 12 new lockfile packages; `cargo deny check` passes.
- Measured against chrono-tz, tz-rs with tzdb_data, time-tz and jiff's
  other constructors ([Pacific time-zone crates][pactz]). tz-rs with
  tzdb_data is smaller; jiff was chosen for one crate covering the calendar
  and the zone with no build-time environment or file.

---

## R39. Roots are DER in every package

**Status: accepted** (owner, 2026-10-01). Settles the PEM item that R36
left open in ROADMAP.md.

- **Decision:** a caller's root reaches every package as DER: a native
  certificate object in Java, .NET and Go (R36), DER bytes everywhere
  else. Node's `RootInput` is `Uint8Array` only, and Ruby's
  `Config.new(roots:)` takes `#to_der` objects or DER Strings. Both
  deleted their hand-written PEM unwrapping. A PEM string is refused at
  config time with an error that points at the README, which gives the
  conversion: `new X509Certificate(pem).raw` from `node:crypto`, or
  `OpenSSL::X509::Certificate.new(pem).to_der`.
- **Why:** the module's `init` takes base64 DER only
  (`Verifier::new(roots: &[Vec<u8>])`), Apple's PKI page ships `.cer`
  files that are already DER, and every fixture root is DER. Python,
  Swift and PHP already took DER bytes, and PHP already refused PEM.
  Two wrappers decoding a text format by hand was code the
  one-implementation rule asks wrappers not to hold, for an input no
  one has to start from.
- **The core's ABI takes DER only**, and the WIT does not change.
- **Exceptions, both outside the wrappers:** the Rust crate's
  `TrustAnchor::from_pem` stays, for Rust callers holding PEM, until the
  owner decides otherwise; `aprv-server`'s `--roots` file keeps reading
  PEM blocks beside base64 DER lines, because an operator writes that
  file by hand and PEM is what certificate tools print.
- **The gate is unchanged:** the error messages name no crypto API, so
  neither the one-implementation allowlist nor either package's own scan
  needs an exception for them.

**Amended 2026-10-01** (owner, the same day; Q6). Wrappers pass a
caller's root bytes as they are, and the core reads DER or PEM.

- **Decision:** after base64 decoding `init`'s configuration, the core
  reads each root entry by its bytes (`TrustAnchor::from_der_or_pem`). A
  first byte of `0x30`, an ASN.1 SEQUENCE, is one DER certificate, read as
  before. Bytes that start with `-----BEGIN`, after any ASCII whitespace,
  go to OpenSSL's PEM reader (`PEM_read_bio_X509` until the input
  ends), and every certificate in them becomes an anchor, so a PEM
  bundle is one entry. Each one is held to the DER reader's bar through
  the DER OpenSSL encodes from it; OpenSSL does not check that a
  certificate fills its block, so bytes after it inside the block are
  dropped where DER input with them is refused. No certificate, a block
  OpenSSL refuses, or anything else is the existing refusal, with the
  existing message. No format parameter, no new error kind, no WIT
  change: the ABI version stays, and the WIT's comment that a root is
  `<base64 DER>` waits for the next ABI change, since CI diffs that file
  (done in ABI 0.2.0, R46).
- **PEM is read as OpenSSL reads it.** A block starts at the start of a
  line. Text around the blocks, and blocks of other types (a key, a
  `TRUSTED CERTIFICATE`, a CRL), are passed over, so a bundle with a key
  in it yields its certificates; such a block on its own is refused.
  `X509 CERTIFICATE` is read as `CERTIFICATE`. The reader passes OpenSSL
  a password callback that refuses: OpenSSL's default one prompts on the
  terminal, or reads stdin, for an encrypted block (`Proc-Type:
  4,ENCRYPTED`), which would block a native caller and could open the
  block with a typed passphrase. An encrypted block is refused instead. The module was never
  exposed: its OpenSSL is built with `no-ui-console`.
- **Why:** the format is decided in one place, by OpenSSL, and no
  wrapper or caller has to convert anything. A PEM file read from disk
  is a root as it stands in every package that takes bytes.
- **Wrappers:** Node's `RootInput` stays `Uint8Array`, and a string is
  still a `TypeError`: PEM text goes in as its bytes. Ruby's `Config`
  drops its check for `-----BEGIN` and passes every String on. Python,
  Swift and PHP already passed bytes on. Java, .NET and Go take
  certificate objects and pass their DER, unchanged. No wrapper reads
  either format, and the one-implementation allowlist is unchanged.
- **`TrustAnchor::from_pem`** is no longer an exception: it goes through
  the same OpenSSL reader and returns the first certificate.
- **`aprv-server`'s `--roots` file stays an exception, without a reader
  of its own** (owner, 2026-10-02; Q10). The server still unwraps PEM
  `CERTIFICATE` blocks to DER before `init`, because `GET /v1/info`
  reports each root's SHA-256 and the Java and PHP clients compare those
  with the DER they hold. The `pem` crate now reads each block: it matches
  the END label to the BEGIN label and decodes the base64. The server
  keeps only the file's line rules (base64 lines, `#` comments, blank
  lines, where a block starts and ends) and its existing refusals
  (docs/evidence/2026-10-02-server-roots-pem.md). It does
  not link OpenSSL, so `Certificate::all_from_pem` was not an option
  there. A base64 line in that file may now carry PEM bytes, which reach
  `init` unchanged; `GET /v1/info` then reports the SHA-256 of those PEM
  bytes, one fingerprint however many certificates they hold, so a
  client holding the DER fails closed against it. Give such a client a
  file of DER lines or PEM blocks.
- **`--roots` also takes a DER certificate file, and repeats** (owner,
  2026-10-02; Q14). A file whose first byte is `0x30`, the rule the core
  applies to a root entry, is one DER certificate, so Apple's `.cer`
  files go in as they are; any other file is read as above. The server
  does not parse the DER: it passes it to `init` whole, so a truncated or
  otherwise broken `.cer` is the module's refusal at start (exit 2), and
  `/v1/info` reports the SHA-256 of the file's bytes, which is the DER's.
  Each `--roots` flag adds its file's roots, in order; managed mode, which
  takes its roots on stdin, is unchanged.

**Amended 2026-11-03** (owner). A root must be a
root: every anchor must sit above the WWDR intermediate.

- **Why:** the core looks for the intermediate below the anchor. A
  receipt's WWDR marker is read from the path once the anchor is taken
  off it, and a JWS path must be exactly leaf, `x5c[1]`, anchor. So an
  anchor that is the intermediate, or below it, never verifies a receipt
  or a JWS: `INVALID_CERTIFICATE_PURPOSE` and `UNTRUSTED_CHAIN`. Pinned
  beside its root, the intermediate makes the order of the anchors
  decide: after the root, a genuine input verifies; before it, OpenSSL
  ends the path at the intermediate and the genuine input is refused with
  those reasons (measured with the generated receipt and transaction JWS;
  `an_anchor_at_the_intermediate_never_verifies_and_beside_the_root_its_order_decides`
  in `rust/tests/trust_pinning.rs`). Every case fails closed: what is
  refused is genuine, and nothing unsigned is accepted.
- **Decision:** documented, not refused. `TrustAnchor`,
  `ConfigBuilder::roots`, `rust/README.md` and SURFACE.md §2 say to pin
  roots only. Refusing an anchor that carries the WWDR marker at
  `build()`, and making the per-anchor runs independent of one another,
  stay open.

**Amended 2026-11-03** (owner). One public reader.

- **Decision:** `TrustAnchor::from_der_or_pem` is the only public way to
  make an anchor. `TrustAnchor::from_pem` is removed and
  `TrustAnchor::from_der` is private; the exception for `from_pem` above
  ends here.
- **Why:** `from_pem` kept the first certificate of a bundle and dropped
  the rest without an error, where `from_der_or_pem` on the same bytes
  returns them all. A caller who passed Apple's three-root bundle to it
  pinned one root, which keeps working until the day Apple signs under
  another. Two readers with different cardinality on one type is the
  mistake; `from_der` was a second spelling of the DER half of
  `from_der_or_pem`.
- **Who it reaches:** Rust callers only, and only those building from git
  or a path: the crate has never been published to crates.io. A doctest
  in `src/lib.rs` fails to compile if either reader becomes public
  again.

---

## R40. JSON from `serde_json`, each document as a map of raw values

**Status: accepted** (owner, 2026-10-01; variant B the same day;
amended 2026-10-02).

- The core reads its three JSON documents, a JWS header, a JWS payload and
  the `verifyReceipt` request body, with `serde_json` (its `raw_value`
  feature on the dependency the core already had; no new crate), each into
  a `BTreeMap<String, &RawValue>`. A member nobody reads is checked against
  the grammar and skipped without being built, iteratively, on a heap
  stack of one byte per nesting level. `alg`, `x5c`, `signedDate` and
  `receipt-data` are then parsed from their raw text. The endpoint reads
  the first value and nothing after it (`StreamDeserializer::next`); a JWS
  header or payload allows only whitespace after its object (`from_str`).
- Reason: the owner's rule that a well-maintained library replaces
  hand-written code. `rust/src/json.rs` was 370 lines of grammar
  (566 with its tests), the one parser the core kept beside OpenSSL and
  `serde_json`; it is about 95 lines of glue now (230 with tests).
- What was deleted: the reader, and its three bounds, `MAX_NESTING_DEPTH`
  64, `MAX_NAME_LENGTH` 50,000 UTF-16 units and `MAX_NUMBER_LENGTH` 1,000
  characters; `rust/tests/input_size_caps.rs` lost the two tests of those
  bounds (`a_body_nested_past_the_limit_answers_21002`,
  `jws_json_nested_past_the_limit_is_refused`), and its two at-the-limit
  tests became `a_deeply_nested_body_verifies` and
  `deeply_nested_jws_json_reaches_the_signature_check`, which pin that
  nesting within the size caps changes no verdict.
- What the core still refuses, in skipped values too: comments, trailing
  commas, leading zeros, `+`, `NaN`, unescaped control characters, escapes
  RFC 8259 does not define, a byte order mark, bytes that are not UTF-8,
  and anything but whitespace after a JWS object. A duplicate name keeps
  its last value. `signedDate` (and `receiptCreationDate`, its stand-in
  since Q67) keeps the reference conversion from its raw text: an
  integer must fit an `i64`, a number with a fraction or an exponent is
  truncated within that range, and anything else, an integer past `i64`
  included, is no instant, so the next date or the clock stands in. One
  reading changed beside the bounds: a lone surrogate escape is refused
  in a name or in a value the core reads, where the old reader made it
  U+FFFD and Jackson keeps it (R20 row). No shared case reaches it.
- The bounds the core no longer has, and why that is acceptable: the
  input caps (3,145,728 bytes for a body, 262,144 for a JWS) already bound
  the work, and the three bounds prevented no blow-up. Measured natively
  on the worst 3 MiB body each reader admits, best of five
  ([serde_json][jsonserde]): 321,563 distinct members cost the old reader
  26 ms and 46 MB and this one 83 ms and 26 MB; an array of 63-deep
  objects 11 ms and 240 B against 6 ms and 521 B; 1.5 million levels of
  nesting, which the old reader refused, 5 ms and 3.1 MB. A 3 MiB name,
  number or string is read in linear time by both and copied at most
  once. `serde_json`'s own recursion limit (128) applies to the values the
  core builds, the one-level map and the `x5c` array, and not to the
  values it skips.
- Five shared cases crossed the deleted bounds with genuinely signed
  inputs and are port-defined now, each listing Java's answer and the
  core's (R20 rows of 2026-10-01). An endpoint case lists `/status` values
  with `oneOf`, a schema form added for it; every runner that evaluates
  endpoint cases reads it.
- Java kept `BoundedJson` and its three bounds until 2026-10-05; it now
  reads under Jackson's default constraints and the same size caps
  (docs/design/java-notes.md). The R20 rule forbids code in either
  implementation written to imitate the other.
- Rejected: variant A, `Map<String, Value>`, which builds a tree of
  unsigned input at up to 126 times its size (396 MB for one 3 MiB
  request; a pooled Wasm instance keeps the memory it grows).
- Cost: `aprv.wasm` −6,285 bytes (2,813,436 to 2,807,151; gzip −631),
  no new lockfile package, `cargo deny check` passes.

**Amended 2026-10-02: `aprv-wire` writes its JSON with `serde_json` too.**
The bindings' writer (`rust/bindings/wire`) was a hand-written string
escaper and object builder beside a `serde_json` already in the graph. It
is now `Serialize` impls over the surface types and derived envelopes,
and `init`'s configuration is read as a `serde_json` map, with a derived
struct refusing a repeated `roots`. The bytes do not change: `serde_json`
escapes the set 0.7's writer did (`"`, `\` and U+0000 to U+001F, with
`\b`, `\f`, `\n`, `\r`, `\t` and lower-case `\u00XX`), writes everything
else raw, and writes members in the order they are serialised. A test in
`aprv-wire` pins a fully populated receipt answer, controls, raw
non-ASCII, negative and repeated attribute keys and `i64` extremes
included, to the text the old writer produced for it. `serde_derive` is a
build-time proc macro, outside the core's graph that
`tools/check-layering.mjs` inspects. One message moves: a configuration
with two faults now names a stray member before a `roots` that is not a
list, where the old reader took them in document order. Hosts write the
configuration themselves, so only a hand-made one carries two faults.

---

## R41. The public API in 0.8: internals hidden, one way to build a Config, two Java artifactIds

**Status: accepted** (owner, 2026-10-01; amended 2026-10-02,
2026-10-03 and 2026-10-04). Settles the API items R36 left open in
ROADMAP.md (item 5) and the Java artifact naming (item 11).

0.8.0 is the first release of the Wasm-backed packages. A public name
removed now breaks no one who has built on those packages; removed after
the release, it is a breaking change for every caller. So the audit of
2026-10-01 trimmed each package to what a caller needs, in two buckets.

- **Bucket A: internals that leaked into the public surface are hidden.**
  - Rust: the top-level `decode_receipt_data` becomes `pub(crate)` in
    `receipt.rs`. `aprv-surface`, built in lockstep with the core, reads
    the configuration's base64 roots through the `doc(hidden)`
    `__internal` hook the tests already use.
  - Go: `(*ReceiptPayload).String` and `(*JSONPayload).String` repeated
    `ToJSON()` and `JSON()`, and go. `Environment.String` and
    `Reason.String` stay: each is the `fmt.Stringer` of a string type,
    not a second rendering.
  - Swift: `Environment.appleValue` returned `rawValue`, and goes.
  - Node: `VerificationError` was exported from both entry points but
    never thrown, and goes. The failure is the result's `failure`.
  - PHP: `ReceiptPayload::idJson`, `ReceiptPayload::attributesJson` and
    `InAppPurchase::jsonValue` move to `Internal\PayloadJson`.
  - Ruby: `Guest`, `InstancePool`, `Runtime`, `Wire` and `PayloadJson`
    become private constants of the gem's module, and so does
    `RootsRejected`, which `Verifier.create` turns into an
    `ArgumentError` before a caller can see it.
- **Bucket B, option (a): one way to build a `Config` per language, in
  that language's idiom.** The Java-shaped duplicates go.
  - Python: `Config(roots=..., clock=...)`. `Config.create` and
    `Config.defaults` go; the constructor takes any iterable of roots,
    and `None` for either argument means its default, as `create` did.
  - Ruby: `Config.new(roots:, clock:)`. `Config.builder` and
    `Config::Builder` go, and on 2026-10-02 so does `Config.defaults`,
    which only called `Config.new`.
  - PHP: `new Config(roots: ..., clock: ...)`, both arguments defaulted
    and `roots` any iterable. `ConfigBuilder` and `Config::builder()` go,
    and on 2026-10-02 so does `Config::defaults()`, which only returned
    `new Config()`.
  - .NET: `new Config(roots: ..., clock: ...)`, both arguments defaulted
    and `roots` any `IEnumerable<X509Certificate2>`; `null` for either
    means its default, and the constructor refuses what `Build()`
    refused. `Config.Defaults()`, `Config.CreateBuilder()` and
    `Config.Builder` go (owner decision Q21, 2026-10-03).
  - Go, Swift and Node followed on 2026-10-04 (owner decision Q26).
    Go: `NewConfig(ConfigOptions{...})`, where the zero `ConfigOptions`
    is the defaults; `DefaultConfig()` goes, and an explicitly empty,
    non-nil `Roots` is still refused by `NewVerifier`. Swift:
    `Config(roots:clock:)`, both arguments defaulted to `nil`, which
    cannot fail and stores what it is given; `Config.defaults()`,
    `Config.builder()` and `ConfigBuilder` go, and `Verifier(config:)`
    now throws the `ConfigError`s `roots(_:)` and `build()` threw (an
    empty root set; a root the module refuses, found by initialising a
    fresh instance with it), as Go's `NewVerifier` and .NET's
    `Verifier.Create` refuse them. Node: `createConfig()`,
    an option left out taking its default; `defaultConfig()` goes from
    both entry points.
  - Rust: `Config::default()`. `Config::defaults()` goes.
    `Config::builder()` stays: it is the fallible build, and the one
    place a bundled root that did not load is a `ConfigError`.
  - Go and Swift: the byte caps (`MaxReceiptBytes`, `MaxRequestBytes`,
    `MaxJWSBytes`; `maxReceiptBytes`, `maxEndpointRequestBytes`,
    `maxJwsBytes`) only restated the core's numbers, and Go's three JSON
    bounds named limits the core no longer has (R40). Nothing in either
    package read them, so made private they would be dead code; they are
    deleted, and each README states the caps. The module's `TOO_LARGE`
    tells a caller a cap was exceeded.
  - Python, on 2026-10-02, for the same reason: `receipt.MAX_RECEIPT_BYTES`,
    `endpoint.MAX_REQUEST_BYTES` and `jws.MAX_JWS_BYTES` go, and with them
    the `endpoint` and `jws` modules, which held nothing else.
    `receipt.MAX_EMBEDDED_CERTIFICATES` and `receipt.MAX_SIGNER_INFOS`
    stay.
  - .NET: `JsonPayload.Create` stays. The constructor is private, so
    `Create` is the payload's one public way to be built, not a
    duplicate.
  - Kept as they are: the result and payload types' public constructors,
    which callers use to build values in their own tests; Java's
    `Config`, `Config.defaults()` included: it is the shape the others
    came from, and Java has no default arguments. (On 2026-10-01 Ruby's
    and PHP's `defaults` were kept here too; the next day's decision
    above removed them. Rust's payload and failure constructors went on
    2026-11-01: `Failure::new` and `JsonPayload::new` are crate-private
    and the receipt structs `#[non_exhaustive]` without `Default`, so
    only a `Verifier` makes one; SURFACE.md §4.)
- **.NET reads and writes JSON with `System.Text.Json` (2026-10-02).**
  The package's hand-written reader and writer (`Internal/Json.cs`, 610
  lines, and `OrderedMap`) existed because `System.Text.Json` is a
  package, not part of the framework, on netstandard2.0, and an assembly
  built against a newer copy than a .NET Framework or Unity host carries
  needs binding redirects. The owner chose the package over maintaining a
  parser. The module's answers are read with `JsonDocument` (`MaxDepth`
  128; the deepest answer is six levels, and a verified JWS payload is a
  string inside it), `ToJson` is written with `Utf8JsonWriter`, and no
  reflection serializer is used, so the trimmed build stays clean.
  `ToJson` escapes with the library's `UnsafeRelaxedJsonEscaping`: less
  hand-written code beats byte-identical output (the owner's decision
  Q20, 2026-10-02), so a custom `JavaScriptEncoder` that kept 0.7's
  escaping was dropped the same day. The text can differ from 0.7's in
  escaping only: upper-case hex in `\u` escapes, and `\u` escapes for
  U+007F to U+009F, U+2028 and U+2029, private-use, U+FEFF, noncharacter
  and unassigned code points, and every character outside the BMP (as a
  surrogate pair), which 0.7 wrote as themselves. Old and new were
  compared on the 187 `verifyReceipt` and 114 `verifySignedData` cases
  of `fixtures/cases.json` and 14 hand-built payloads, on both assets:
  every verdict and every `verifySignedData` payload text is the same,
  and of the 81 verified receipts' and 14 payloads' `ToJson` texts, 10
  differ, each with the same JSON value. The 50 `verifyReceiptEndpoint` cases were
  not compared (their answers carry the wall clock), nor the 33
  `decodeBase64` cases (no JSON output). A lone surrogate in a hand-built
  payload, which has no UTF-8 form, is now written as `\uFFFD`
  ([.NET JSON][stjout]). net8.0 gains no dependency; netstandard2.0 takes
  `System.Text.Json` 10.0.12, which brings `Microsoft.Bcl.AsyncInterfaces`,
  `System.IO.Pipelines`, `System.Text.Encodings.Web` and
  `System.Threading.Tasks.Extensions` and raises `System.Buffers`,
  `System.Memory`, `System.Numerics.Vectors` and
  `System.Runtime.CompilerServices.Unsafe` (dotnet/README.md, "How it
  runs").
- **Java: two artifactIds at one version, unchanged.**
  `apple-purchase-receipt-verifier` (BouncyCastle) and
  `apple-purchase-receipt-verifier-wasm` stay, with no qualifier. The
  `-wasm` POM description and README say that it is the newer engine,
  offered as a preview whose public API may still change before 1.0, and
  that the BouncyCastle artifact is the long-standing one. A `-wasm`
  version qualifier on one artifactId would sort below the plain release,
  so Dependabot and Renovate would propose the BouncyCastle build to every
  Wasm user as an upgrade. Two artifactIds keep the engines apart, and a
  release stays one of the month's Maven Central releases, where a
  second version per release would spend two. **Amended 2026-10-04:** the
  `-wasm` upload is held behind the repository variable
  `APRV_PUBLISH_JAVA_WASM` until the owner judges the preview API settled,
  because a version on Central is permanent (Central does not delete or
  replace a published release); the artifactId, the
  shared version and the release-please wiring are unchanged, and the
  main artifact deploys on every release (BOOTSTRAP.md, "Maven Central").
- **The shared cases do not change.** The Python and PHP conformance
  runners build their `Config` with the constructor now; no case and no
  fixture moved.
- **Still open:** Node's `createConfig()` and `createVerifier()` names
  (ROADMAP.md, item 5).

## R42. The module states its input length and the environment

**Status: accepted** (owner, 2026-10-02; decisions 2a A and Q19 A,
recorded 2026-10-03). Two facts every host needs that only the core can
know move into the module's answers, and each copy outside the core and
the Java implementation goes.

- **Decision, the input length (2a A):** `init` answers
  `{"ok":true,"max_input_bytes":N}` where it answered `{"ok":true}`;
  `{"ok":false,"message":"..."}` is unchanged. `N` is the most bytes of
  one input a host needs to hand the module: a longer input may be cut to
  this length, and the module answers `TOO_LARGE` for it (21002 from
  `verify-receipt-endpoint`). The core computes it from its caps, the
  largest plus one (`MAX_INPUT_BYTES` in `rust/src/lib.rs`, 3,145,729
  today), so no second literal exists; `aprv-wire` writes it, and
  `init-result.schema.json` requires it.
- **Why:** seven wrappers kept the number (Node's `MAX_INPUT_BYTES`, Go's
  `maxInput`, Python's `MAX_INPUT_COPY`, Swift's `maxInputBytes`, .NET's
  `MaxLoweredInputBytes`, Java `-wasm`'s `MAX_INPUT_BYTES`, PHP's
  `Input::MAX_BYTES`), and `aprv-server` kept the cap itself
  (`MAX_BODY`). A cap change in the core was a change in eight places
  that no test tied together.
- **What reads it:** each host reads `max_input_bytes` after `init` and
  deletes its copy. `aprv-server` reads it from its first `init`, cuts a
  body or stdin to it, and answers HTTP 413 (CLI exit 3) for a body of
  that length or longer, the behaviour of #219 with the module's number;
  `GET /v1/info` and `aprv info` report it as `limits.max_input_bytes`,
  which replaces `max_body_bytes`. The Java `-wasm` artifact reads it
  from `init` on Endive and from `GET /v1/info` on the server engine,
  where a server that states none is refused as a source. An accepting
  answer without the number comes from a module older than its host, and
  every host treats it as a module failure, never as a verdict.
- **The WIT does not change.** `init(config-json) -> string` keeps its
  signature; only the string's shape moved. The WIT's doc comment, which
  still quotes `{"ok":true}`, waits for the next ABI change, since CI
  diffs that file (done in ABI 0.2.0, R46).
- **Decision, the environment (Q19 A):** a verified answer of
  `verify-receipt` and of `verify-signed-data` carries a top-level
  `environment` beside `payload`:
  `{"verified":true,"payload":...,"environment":"Sandbox"}`, the value
  `"Production"`, `"Sandbox"` or `null`. The payload's own JSON
  (`ReceiptPayload.toJson`, the C ABI's `receipt_payload`) does not
  change, and neither does `verify-receipt-endpoint`, whose response
  already writes Apple's `environment`.
  - A receipt's comes from `receipt_type`: `Production` and
    `ProductionVPP` are Production, `ProductionSandbox` and
    `ProductionVPPSandbox` Sandbox, anything else (`Xcode`, absent) null.
  - A JWS's comes from the first of the three places Apple documents
    that is present: the top-level `environment` (transaction and renewal
    info), `data.environment` (App Store Server Notifications V2) and
    `summary.environment` (summary notifications). `Production` and
    `Sandbox` map; anything else there, a value that is not a string
    included, is null, and so is a payload with none of the three. The
    first one present decides even when it names neither environment. A
    repeated name keeps its last value, a repeated `data` or `summary`
    included, as everywhere in a payload. The core reads the three in the
    one parse it already made for `signedDate`, reading the members of
    `data` and `summary` from their raw text.
- **Why:** nine languages carried a copy of the mapping
  (`Environment::from_receipt_type` and `from_jws_environment` in Rust and
  their twins in Java, Go, .NET, Swift, Ruby, Python, PHP and Node), and
  none of the seven Wasm packages may hold a rule (ARCHITECTURE.md §9).
  A notification's environment sits one level down, where a caller who
  read only the top-level claim found nothing.
- **Every language exposes it on the result's payload**
  (`ReceiptPayload::environment()` and `JsonPayload::environment()` in
  Rust, `ReceiptPayload.environment()` and `JsonPayload.environment()` in
  Java), and the public helpers are deleted in all nine before 0.8
  ships. In Rust the two functions become `pub(crate)`; `JsonPayload::new`
  reads the environment from the JSON it is given, as a verified payload
  is read. Java's two payload constructors take the environment as their
  last argument, since the shared classes the `-wasm` artifact ships must
  hold no rule; the `-wasm` artifact takes the module's member, and
  refuses a verified answer without it, as it refuses one without
  `payload`. The seven Wasm packages follow on the same branch.
- **The rule lives in two places,** as every verification rule does: the
  core (`rust/src/environment.rs`, `rust/src/jws.rs`) and the
  BouncyCastle implementation (`ReceiptDecoder.environment`,
  `JwsCore.Payload`). `fixtures/cases.json` proves they agree: every
  `status: ok` case of `verifyReceipt` and `verifySignedData` states
  `expected.environment` (113 cases: 74 receipts, 60 Sandbox, 1
  Production and 13 null; 39 JWS, 30 Sandbox, 3 Production and 6 null),
  derived from each fixture's own bytes. `EnvironmentFixtures` writes
  four JWS under a root of their own, one per place with `Production`
  and one whose top-level `Xcode` hides `data.environment`'s `Sandbox`;
  Apple's own test notification covers `data` with `Sandbox`.
- **Port-defined:** a member name with a lone surrogate escape inside
  `data` or `summary`. The core's reader refuses such a name (R40), so
  the container holds no environment for it; Jackson reads on. Apple's
  documents are ASCII, and no case pins it.
- **Rejected for the input length:** B) a new WIT function `limits()`:
  the WIT moves to 0.2.0 and all eight hosts move with it in one PR, for
  a number `init`'s answer can carry. C) a CI check that the seven copies
  equal the core's number: it keeps the copies, and the check is one
  more place to keep in step.
- **Rejected for the environment:** B) only the top-level `environment`:
  every App Store Server Notification would answer null, where Apple puts
  the environment in `data` or `summary`. C) keep the nine helpers: nine
  copies of one rule, seven of them in packages that may hold none.

---

## R43. The Rust tests read ASN.1 with `asn1-rs`

**Status: accepted** (owner, 2026-10-02, decision Q18; recorded
2026-10-03).

- **Decision:** the core's tests take fixtures apart with `asn1-rs` 0.7
  (the parser under `x509-parser`), a dev-dependency of the core crate
  only. `rust/tests/common/ber.rs` keeps the tests' `Tlv` shape over its
  `Any`; the DER writer in `rust/tests/common/mod.rs` writes lengths,
  integers and OIDs through it. The library parses nothing with it, and
  `cargo tree -e normal` does not list it.
- **Why:** the reader the tests used was the core's own pre-OpenSSL BER
  reader, 391 lines kept in `rust/tests/common/der.rs` for the tests
  alone. The project does not maintain an ASN.1 parser.
- **What stays hand-written:** each deliberate fault (a wrong length, an
  indefinite length with or without its end-of-contents, a retagged
  value) is written as bytes in the test that states it, since no library
  writes malformed encodings; and the join of a constructed
  `OCTET STRING`'s chunks, which `asn1-rs` 0.7 does not do.
- **Measured:** every fixture the old reader parsed reads into the same
  tree, the writer's output is byte-identical, and the suite lists and
  passes the same 668 tests ([asn1-rs in the tests][asn1rs]).
- **Rejected:** A) RustCrypto `der`: DER only, so it cannot open Apple's
  or Xcode's receipts, which are BER. B) OpenSSL's ASN.1 API from the
  tests: raw FFI with no safe Rust API over it, `unsafe` code in the tests
  for a job a safe crate does. C) Keep the hand-written reader: the
  parser this decision removes.

---

## R44. Two JWS rules kept looser than the RFCs: `crit` and high-S

**Status: accepted** (owner, 2026-10-06, decision Q70 for `crit`).

Both are deliberate deviations, and the core and Java agree on each, so
neither is an R20 divergence.

- **`crit` is ignored.** RFC 7515 §4.1.11 says a recipient MUST reject a
  JWS whose `crit` header lists an extension it does not understand. Both
  implementations read `alg` and `x5c` and nothing else from the header
  (R40), so `crit` is never looked at. Whether Apple's App Store Server
  Library honours `crit` was not checked; the decision rests on the
  argument below alone.
  - Why: the header is inside the signing input, so only Apple can set
    `crit` on a JWS that verifies. Rejecting it could only ever refuse
    Apple-signed data, and the goal is never to refuse Apple-signed data
    by mistake.
  - What it cannot open: a `b64: false` JWS (RFC 7797), the one
    registered extension that changes how a JWS is read. Both
    implementations base64url-decode the payload segment and read the
    result as JSON, so an unencoded payload is refused as malformed or
    unreadable, whatever `crit` says.
- **High-S ES256 signatures are accepted.** For an ECDSA signature
  (r, s), the pair (r, n − s) also verifies. Anyone holding a JWS can
  rewrite its third segment without a key, and the header and payload
  stay byte-identical. Apple documents no low-S rule, and the one
  genuine Apple JWS in the corpus proves nothing about the others, so
  refusing high-S could refuse genuine JWS. Both implementations accept both
  forms.
  - Consequence: strict base64url (`rust/src/base64.rs`) leaves a JWS
    two spellings, not one. Callers dedupe on a field of the verified
    payload, `transactionId` (or `originalTransactionId`) for a
    transaction and `notificationUUID` for a server notification, never
    on the JWS string or its hash (INTEGRATION.md, README.md).
- **Rejected:** A) honour `crit` and refuse unknown extensions: risks
  refusing Apple-signed data and protects against nothing Apple did not
  sign. B) refuse high-S: refuses genuine Apple JWS. C) normalise high-S
  to low-S before handing the JWS back: the library returns the payload,
  not the JWS, so there is nothing to normalise for the caller.

---

## R45. The endpoint answers 21009 for an in-app purchase it cannot read

**Status: accepted** (owner, 2026-10-06, decision Q71).

- **Decision:** when a receipt verifies but one of its attribute 17
  values does not decode into an in-app purchase, the
  `verifyReceipt`-compatible endpoint answers `{"status":21009}` with no
  receipt. Both implementations test the same thing: the payload's
  `unknown_attributes` holds a key 17 (`rust/src/endpoint.rs`,
  `EndpointResponse.render` in Java).
- **What "does not decode" means:** the value is not an attribute SET
  the walk can read: not a SET at all, over the depth or node bound, an
  entry of fewer than three fields or whose value is not an OCTET STRING,
  or an entry whose type is out of range. Each such value goes whole to
  `unknown_attributes[17]` (the owner's rule of 2026-09-27). A purchase
  whose SET reads but one of whose fields does not decode is still a
  purchase: it stays in `in_app` without that field and the answer is 0,
  as for a top-level field that does not decode.
- **Why:** before Q71 the endpoint answered 0 and left the purchase out of
  `in_app`. Apple signed that purchase, so an app server reading the 0
  could deny a customer who paid. 21009 is what the endpoint already
  answers for `UNREADABLE_PAYLOAD`, which THREAT-MODEL.md tells an
  integrator to alert and escalate on rather than deny.
- **Scope:** the endpoint only. `verifyReceipt` and `toJson` still return
  the receipt with the raw value under `unknown_attributes["17"]`.
- **A field that does not decode stays a 0** (owner, Q73, 2026-10-06).
  Answering 21009 when a decodable purchase's product, transaction or
  date field does not decode was considered and declined: Apple has
  never signed such a field, the endpoint cannot mark it in Apple's
  shape, and `verifyReceipt` already hands the caller the raw value to
  decide on.
- **Cases:** `endpoint/unparseable-in-app-purchase-answers-21009` (its
  receipt answered 0 with an empty `in_app` before Q71) and
  `endpoint/in-app-purchase-with-unreadable-fields-answers-0`.

---

## R46. ABI 0.2.0: the environment as a WIT enum, `now-ms` as an `s64`

**Status: accepted** (owner, 2026-11-02; decisions D1 to D5 and D7 of
the ABI 0.2.0 plan). Amends R23 (the environment) and R24 (the type of
`now-ms`). Released with 0.13.0.

- **Decision, the WIT:** the package becomes `aprv:verifier@0.2.0`.
  `env` is `enum environment { production, sandbox }` and `now-ms` is an
  `s64` on all three verify calls. The doc comments now say what `init`
  answers (`max_input_bytes`, R42), that a root is DER or PEM (R39) and
  that an empty `roots` list is refused (R23, Q30). The import is still
  exactly `random-get`. Both changes flatten to the core types 0.1.0 had
  (an enum of two cases to an `i32` discriminant, `s64` to `i64`), so a
  hand-rolled host keeps its signature table and changes only the
  version in its names; jco and Wasmtime bindings take a case name.
- **Decision, the checked lift (D1):** wit-bindgen 0.63.0 lifts an enum
  with `transmute` unless debug assertions are on, which is why R23
  rejected an enum. `[profile.wasm.package.aprv-abi] debug-assertions =
  true` in `rust/Cargo.toml` turns them on for the guest crate alone
  (cargo keeps `-C overflow-checks=off`). Measured on the real module
  ([enum lift][enumlift]):
  - unchecked, env 2 answered as production (21007 for the sandbox G5
    receipt) and 255 and 2^32-1 as sandbox, all as values;
  - checked, 0 and 1 answer as themselves and 2, 255 and 2^32-1 trap:
    `Trap::UnreachableCodeReached` on Wasmtime, `wasm error:
    unreachable` on wazero, `RuntimeError: unreachable` on V8 and
    `TrapException: Trapped on unreachable instruction` on Endive;
  - the check costs 4,865 bytes (+0.17%) against the unchecked enum, and
    the 0.2.0 module is 4,525 bytes larger than 0.1.0's. A panic hook
    that traps would add 317 bytes and is not used;
  - `tools/reproduce-wasm.sh` rebuilds the module byte for byte.
- **What the check reads (added 2026-11-04):** the lift is
  `Environment::_lift(arg as u8)`, so it reads only the low 8 bits of the
  core `i32`. That is the canonical ABI's rule: a two-case enum's
  discriminant is a `u8`, and `lift_flat_unsigned` takes the `i32` modulo
  2^8. A low byte of 0 is production, 1 is sandbox, and any other low
  byte traps; 256 answers as production and 257 as sandbox. 2^32-1 traps
  because its low byte is 255. Every wrapper passes only 0 or 1, so no
  wrapper can reach the difference; the Rust ABI host and
  `tools/wasm-trap-host.mjs` pin 256 and 258, and the `abi-call` fuzz
  oracle expects the same rule.
- **The guard is the existing tests.** Every hand-rolled host's
  "env 2, 255, 2^32-1 traps" test and the ABI fuzz oracle fail without
  the setting (shown on the Rust ABI host with an unchecked build); each
  test's comment names it.
- **Decision, `now-ms` (D2):** an `s64`, the core's own instant, so
  every value reaches the core and the guest's u64-to-i64 refusal goes,
  with `aprv-surface`'s `now_ms_from_u64` and `endpoint_internal_error`.
  `aprv-server`'s `X-Aprv-Now-Ms` header and `--now-ms` flag narrow to 0
  to `i64::MAX`: above it is a 400 or a usage error, where 0.1.0 took
  any u64.
- **Decision, clocks before 1970 (D3):** every package still answers
  `INTERNAL_ERROR` (21009 at the endpoint), refusing the clock before
  the call. Java `-wasm` had relied on the u64 for it; both its engines
  now refuse it themselves, with the message .NET uses.
- **Decision, the C ABI (D4):** `AprvEnvironment` keeps 1 and 2.
  Renumbering would turn an existing caller's 1 from production into
  sandbox, and 0 stays invalid for a zero-initialised argument.
- **Not in this version (D5):** an `endpointJson` export (ROADMAP.md)
  and the `expect {bundleId, environment}` argument (R36). Either would
  cost another ABI version later.
- **Rollout (D7):** one pull request moves every binding, merged just
  before the 0.13.0 release pull request, whose branch refreshes the Go
  and Swift copies and every pin (R14). Until that release merges,
  `go test` and `swift test` in a plain checkout of `main` meet the
  committed 0.1.0 module and fail with an ABI error; CI on a pull request
  tests the module it builds, and so, since R35's amendment of the same
  day, does the nightly corpus.
- **Who it breaks:** a host bound to the `aprv.component.wasm` or
  `aprv.wit` release assets of 0.1.0, `aprv --component` with a 0.1.0
  component, and a PHP package of this release against a separately
  deployed `aprv` of an earlier one (the `abi` strings differ).
- **Decision, doc-only WIT edits** (owner, 2026-11-02, D6 of the plan):
  a name or a type in the WIT is the ABI and moves the package version; a
  doc-comment-only edit does not. 0.1.0's comments went stale (R39, R42)
  and waited for the next bump because the old wording ("changing the WIT is changing the ABI
  version") made fixing them cost a full bump. The rule is checked, not
  trusted: on a pull request `rust-wasm-checks` runs
  `tools/check-wit-version.sh` against the base, which, when the
  `package` line is unchanged, requires `wasm-tools component wit` of
  both files to match once their `///` lines are dropped.

---

## R47. Certificate revocation: a built-in list, `distrust`, and Apple's lists passed in

**Status: accepted** (owner, 2026-11-05, on the plan's fourth version,
after several adversarial review rounds). The contract is
[docs/design/revocation.md](../design/revocation.md); the survey behind
it is [the revocation survey][revsurvey]. Released with 0.14.0. Reverses
SURFACE.md §3's plan of 2026-09-28 that a revoked certificate would be
`INVALID_CERTIFICATE`, and docs/design/0.7-api.md's "Room for revocation
checks later".

- **The gap it closes:** the chain is judged at the payload's own date,
  so a payload signed with a leaked Apple key and back-dated into its
  certificate's validity window verified until a release removed the
  root (THREAT-MODEL.md §3.10). Apple's own libraries check nothing
  offline, and online they run OCSP only, with the validity date moved
  to now, which fails every old JWS whose leaf has expired.
- **Decision, three layers, all offline:** a built-in list compiled into
  the core and into Java (`certs/revocations.json`, append-only, written
  by `tools/refresh-apple-revocations.mjs` from Apple's lists and watched
  daily by `apple-revocation-watch.yml`); the caller's `distrust`
  entries (issuer id and serial); and Apple's CRL files, downloaded by
  the host on its own schedule and passed to `Config` as
  `revocationLists`. No library opens a socket, starts a timer or keeps
  an HTTP client: a host refreshes by building a new `Verifier`.
- **Decision, a ninth reason:** `CERTIFICATE_REVOKED`, appended after
  `INTERNAL_ERROR` in every package; 21003 at the endpoint; code 17 in
  the C ABI. A distinct reason lets a caller alert on a revoked Apple key
  instead of reading it as an expired certificate. It is a source break
  for exhaustive matches (Swift `switch`, .NET `IVerifier`
  implementers), accepted for that reason.
- **Decision, the check's place:** after the path, the markers and the
  signature, before the payload is read, so a revoked key cannot steer
  the verdict to `UNREADABLE_PAYLOAD`. Per signer for a receipt, so
  another genuine SignerInfo still verifies it.
- **Decision, revocation ignores dates.** The holder of a leaked key
  picks the payload's date, so a listed serial is revoked whatever its
  `revocationDate`. Only `certificateHold` depends on time: it counts
  while its list is fresh at the call's clock. A stale or missing list
  passes (owner: no outage when Apple's CDN is down);
  `revocationValidUntil` exposes it for monitoring.
- **Decision, three reasons revoke nothing** (owner, 2026-12-22, before
  0.14.0 shipped): `affiliationChanged`, `superseded` and
  `cessationOfOperation` say that a certificate went out of use, not that
  its key leaked. Until then every reason but `removeFromCRL` revoked, so
  the day Apple listed a replaced signing certificate, every genuine
  receipt and JWS it had signed would have failed, on every host with
  that list. Apple does list for such reasons: of the 56,006 entries on
  WWDR G1's frozen list 18,267 are `keyCompromise` ([the revocation
  survey][revsurvey]) and the other 37,739 all `superseded`. That is
  also the measure of the cost below: `superseded` was Apple's only other
  label there, not a finding that a key is safe. An entry with no reason, `unspecified` or an
  unknown reason still revokes. The rule covers a leaf, an intermediate
  and an issuer of lists alike, and the built-in list takes no such
  entry; one already built in keeps revoking if Apple later relabels it.
  Accepted cost: a leaked key that Apple lists under one of the three is
  caught only by `distrust`, and the daily watch reports each such entry
  once so that someone judges it. Rejected: revoking on them for payloads
  dated after `revocationDate` only. The holder of a leaked key picks
  the date, so it stops nobody, and it would make both implementations
  judge a field neither uses today.
- **Decision, an issuer is a name and a key:** the issuer id hashes the
  subject and the public key as encoded, because Apple's retired "Apple
  Root Certificate Authority" shares Apple Root CA's key. That retired
  name's list is refused.
- **Decision, ignore versus refuse:** a list that no configured issuer
  signed, or that is older than the built-in list's `newest` for its
  issuer, is refused at build. A genuine list in a shape the profile does
  not read (v1, no `nextUpdate`, an IssuingDistributionPoint, a delta,
  an unknown critical extension, a duplicate serial) is ignored, so a
  format change at Apple cannot stop a host from starting. Critical
  extensions allowed: AuthorityKeyIdentifier and CRL Number on a list,
  reasonCode and invalidityDate on an entry. An entry whose reasonCode is
  unknown or does not read revokes.
- **Decision, an issuer held on its root's list is not accepted,
  when the entry's reason revokes.** `init` has no clock, so
  a `certificateHold` cannot be judged fresh or stale at build; both
  implementations count it.
- **Wire:** `init` takes `revocation_lists`, `revocation_issuers` and
  `distrust` and answers `revocation_urls` and
  `revocation_valid_until_ms`. Only `///` lines of the WIT changed, so
  `aprv:verifier@0.2.0` keeps its version (R46). `aprv-server` takes the
  same settings as flags or in the managed configuration line, and
  `/v1/info` reports them so a client can refuse a server configured
  differently.
- **Not done:** OCSP; OpenSSL's `X509_V_FLAG_CRL_CHECK`, which judges a
  list's freshness at the payload's date and so fails every historical
  verification; any download inside a library; revocation settings in
  the C ABI, which gained only the reason code.
- **Divergences between the core and Java,** recorded under R20's rule:
  - Which problem a refused configuration names first. The core reports
    list problems, then issuers, then `distrust`; Java checks `distrust`
    first. The verdict (refused) is the same; only the message differs,
    and no case pins messages.
  - A Name that is not DER (the AVAs of a SET out of order). Both
    implementations hash such a name as encoded, but BouncyCastle
    re-encodes the TBSCertificate before checking a signature, so Java
    verifies a certificate with such a name only when it is the trust
    anchor. The shared case puts it on the anchor for that reason. A
    root the caller parsed with BouncyCastle is re-encoded before Java
    sees it, so its issuer id is computed over DER; the JDK's parser
    keeps the original bytes.
  - A list signed by an accepted issuer whose times or lengths OpenSSL
    and BouncyCastle read differently. **Recorded and accepted for
    0.14.0, to be revisited** (owner, 2026-12-18; ROADMAP.md,
    "Revocation (0.14.0): open after #535"). Found on 2026-12-18 while
    merging `main` into the branch, and listed here as open until a
    review the same day minted 30 such lists from a test PKI and ran
    each through the core and through Java under BouncyCastle 1.87, the
    pin, and 1.86, the tested floor. Twenty-one answer alike under both
    releases and nine differ ([the list shapes][revshapes]). The
    difference is older than 1.87: eight of the nine rows differ under
    1.86 too. Three kinds:
    - *Java refuses a list the core builds with.* Java decodes the
      whole list before any field, and BouncyCastle refuses a time it
      cannot read. The core refuses only for `thisUpdate`. A
      `nextUpdate` that does not read puts the list outside the
      profile, so the core ignores it; the core never reads a
      `revocationDate`, so it holds the list and revokes. Under both
      releases: a month of 13, or thirteen letters, in a
      `revocationDate` (the core holds the list) or in `nextUpdate`
      (the core ignores it), and a 15-octet GeneralizedTime
      `nextUpdate` that ends in a letter other than `Z` (ignored).
      Under 1.87 alone: 30 February in a `revocationDate` and
      29 February 2027 in `nextUpdate`, which 1.86 rolls into March.
    - *Java holds a list the core ignores, and the verify verdict
      changes.* A `nextUpdate` written as the GeneralizedTime
      `20270101000000.0`, a fraction and no zone, does not read in
      OpenSSL: the core ignores the list, and a certificate the list
      names verifies. BouncyCastle reads it under both releases, so
      Java holds the list and answers `CERTIFICATE_REVOKED`. Under 1.86
      the 29 February 2027 `nextUpdate` is a second such row: Java
      rolls it to 1 March, holds the list and revokes. Also under 1.86,
      Java builds with a list whose `thisUpdate` is 30 February, which
      the core refuses ([the merge probes][revmerge]).
    - *A BER indefinite length inside the list,* on
      `revokedCertificates`. OpenSSL reads it, so the core holds the
      list and revokes; Java refuses the list under both releases.

    Accepted because every row needs a list signed by a configured root
    or an accepted issuer (revocation.md §4), which under the default
    roots means Apple, and Apple's four lists as downloaded on
    2026-12-18 hold none of these shapes: both implementations build
    around them and state the same `revocationValidUntil`, and the
    refresh tool, which refuses a time outside the RFC 5280 form and an
    indefinite length, read all four that day. Nothing unsigned changes
    a verdict. R20's rule calls a divergence that changes an
    Apple-signed input's verdict a bug, and the second kind is one:
    given such a list from Apple, a receipt whose signer the list names
    verifies in the core and is revoked in Java. It stays for now
    on the owner's decision, with no case made port-defined, since no
    shared case holds such a list. The fix is one rule for both
    implementations, with shared cases for the nine rows.
  - A receipt whose bag holds two intermediates with one subject and one
    key and different serials, when the root's list or `distrust` names
    one of them. Neither implementation tries another path after a
    revoked one: the core takes the first of the two in the bag, Java
    took the revoked one in either order, so the verdict differs when the
    other comes first ([the review of 2026-12-22][revreview]). Found
    before 0.14.0 shipped and recorded, not fixed: no Apple certificate
    is known to be in this position, since Apple Root CA's list holds one
    entry and its reason revokes nothing. By R20's rule it is a bug, and
    ROADMAP.md holds the fix.
- **Under BouncyCastle's `org.bouncycastle.asn1.allow_unsafe_integer`,**
  a JVM-wide property a host may set, Java reads a reasonCode with a
  padding octet (`0A 02 00 04`) as its value, where the core and a
  default Java do not read it and revoke. It needs such a code in a list
  Apple signed; recorded, not handled.
- **Cases:** 153 shared cases under `revocation/` in
  `fixtures/cases.json` (schema version 3), from the test PKI that
  `RevocationFixtures` generates under `fixtures/generated-0.7/revocation/`
  and Apple's two stale lists under `fixtures/apple-crls/`. The 1 MiB,
  100,000-entry and 1,000-`distrust` bounds and an injected built-in list
  are unit tests in each implementation (`rust/tests/revocation.rs`,
  `RevocationTest`).

---

## Rejected alternatives

One table for everything the plan measured or considered and rejected.
"Reopen when" names the trigger where one exists.

| Alternative | Measured reason | Evidence | Reopen when |
|---|---|---|---|
| UniFFI (Kotlin over JNA for Java 8, Swift, Python) | Native core and OpenSSL inside the caller's process, class E (R32); the owner's constraint for Java 8 is that hostile receipts are never parsed by native code inside the JVM. It worked: 701 µs per receipt on JDK 21, typed errors in Python | [rust-core spikes][spikes] rows 5, 6; [aprv-server][server], owner constraint | — |
| JNA | Under Tomcat hot redeploy it leaked a Cleaner thread and two native copies per redeploy, on JNA 5.17.0 and 5.19.1, with no public API to stop the thread; native code in the JVM | [rust-core spikes][spikes], "Enterprise deployment shapes" | — |
| jni-rs with hand-written Java | Native code in the JVM (class E); 472 hand-written Java lines and 2 `unsafe` blocks to maintain | [rust-core spikes][spikes], "Java binding bake-off" | — |
| FFM (Panama) | Final only in Java 22 (JEP 454); the floor is 8 | R2 addendum of 2026-09-25 (git history of this file); no evidence note | the Java floor reaches 22 |
| wasmtime4j | JNI; 13 stars; two Wasmtime majors behind; extracts natives; no signal-handler story. Not built | The owner's brief of 2026-09-28; no evidence note | — |
| kawamuray/wasmtime-java | JNI; work in progress; no Linux ARM64. Not built | The owner's brief of 2026-09-28; no evidence note | — |
| Chicory's runtime compiler and interpreter | 18,546 µs and 974,602 µs per receipt on JDK 21, against 701 µs native; Java 11 floor. Endive's build-time compiler replaced it | [rust-core spikes][spikes], timings | — |
| GraalWasm | Java 21 floor; needs JVMCI for speed. Not built | R2 rejected table of 2026-09-25 (git history of this file); no evidence note | — |
| Wasmi 2.0 behind our own cdylib, as the Python default | 11.7 to 12.2 JWS per second per core, just above the floor, against 177 for wasmtime-py in round 8; a 280-line cdylib with 13 `unsafe` blocks and a wheel build per platform that we would own; CPU bounded only by fuel. The security review: one issue reported privately upstream on 2026-09-27; not reachable for `aprv.wasm` | [final Python round][pyfinal]; [Wasmi review][wasmi] | — |
| Wasmi through its C API | Fuel unusable (every call traps with metering on), no memory or instance limiter, malformed modules rejected with no reason | [final Python round §2, §4][pyfinal] | — |
| WAMR, every mode | Fast interpreter 9.4 JWS per second, under the floor; Fast JIT 486 ms cold on one CPU and a JIT inside the boundary; LLVM JIT 153 s cold and about 1 GB RSS; its Python binding is not on PyPI, stale for 12 months and debug-built | [execution modes][modes]; [runtime options][pyopt] | — |
| Pulley | 4.6 to 7.5 JWS per second, under the floor, on every measurement | [execution modes][modes]; [runtime options][pyopt]; [aprv-server §9][server] | reconsidered only for exotic CPUs (R31) |
| pywasm | 0.006 JWS per second (170 s for one JWS); traps are `assert` statements, so `python -O` changes behaviour | [final Python round §1][pyfinal] | — |
| wasmer-python | Abandoned: last release 1.1.0 on 2022-01-07, wheels for CPython 3.7 to 3.10 only | [runtime options][pyopt] | — |
| pywasm3 | 0.5.0 from 2021, sdist only; an interpreter | [runtime options][pyopt] | — |
| WasmEdge | No Python binding: the repository's bindings are Java and Rust | [runtime options][pyopt] | — |
| Extism | A plugin framework with its own calling convention over Wasmtime: `aprv.wasm` would need rebuilding, and it cannot start faster than Wasmtime | [runtime options][pyopt] | — |
| A precompiled `.cwasm` in the Python wheel | 62 to 72 ms to the first result, but a per-platform native-code artifact pinned to one Wasmtime major (48.0.0 refuses a 49 module) and +2.7 MB per wheel | [runtime options][pyopt]; [execution modes][modes] | — |
| mimalloc in `aprv-server` | No throughput gain; 11 MiB more peak RSS in the CLI and 17 MiB in the server; the first verification 18 ms instead of 6 ms; C built by a second compiler | [static musl §4][musl] | — |
| Cosmopolitan (one binary for every OS) | Not measured; rejected by the owner | The owner's brief of 2026-09-28; no evidence note | — |
| napi-rs (native Node addon) | Native core in the Node process (class E), per-platform npm packages; the Wasm module reaches every JS runtime at 1,343 µs per g5 and 4,819 µs per JWS | [ABI v1][abi]; [rust-core spikes][spikes] | — |
| ABI v1: `aprv_call(version, op, ptr, len)` with result handles and our own alloc/dealloc | Worked on every host and cost nothing; rejected by the owner on 2026-09-29 for a specified calling convention with generated bindings where a runtime has them (R23). Operation numbers, a handle table and a byte prefix are three conventions per wrapper that the canonical ABI's typed exports remove | [ABI v1][abi]; [canonical ABI][cabi]; [canonical ABI final][cabifinal] | — |
| `now_ms` as an 8-byte little-endian prefix on the input | A private framing rule inside a byte string; the canonical ABI passes `now-ms` as a typed `u64` argument at no cost | [canonical ABI][cabi] | — |
| One generic `call(op, args...)` export | Loses the per-function signature; a hand-rolled host would have to encode an argument list, which is what the canonical ABI's flattening already specifies | the owner's discussion of 2026-09-29; no evidence note | — |
| WIT `string` for the inputs | A WIT `string` must be UTF-8 and the release-mode lift is unchecked, so 243 non-UTF-8 JWS rows could not cross; `list<u8>` carries any bytes and the core answers as ABI v1 did | [canonical ABI][cabi]; [canonical ABI final][cabifinal] | — |
| A WIT `enum` for the environment | Lifted with an unchecked `transmute` in release builds; a `u32` the guest matches traps on every out-of-range value on every host. Superseded by R46 (2026-11-02): with debug assertions on for `aprv-abi` the lift is checked and traps on every low byte but 0 and 1, though not on 256 or 257, whose low bytes are 0 and 1 | [canonical ABI][cabi]; [canonical ABI final][cabifinal]; [enum lift][enumlift] | — |
| Keeping `env: u32` in ABI 0.2.0 | Hand-rolled hosts would see no difference, but jco and wasmtime-py do not range-check a `u32` (ToUint32, ctypes) and the release assets would keep numbering the environments against nothing a reader can see; the checked enum costs 4,865 bytes and one Cargo setting the existing trap tests guard (R46) | [enum lift][enumlift] | the checked lift stops trapping, or a toolchain drops the per-package `debug-assertions` override |
| WASI 0.2 (`wasm32-wasip2`) as the build target | The canonical ABI is independent of the WASI version; the p1 module with the link-time C file has no WASI imports left to adapt, and the component wrapper needs no adapter. p2 would add the adapter and the `wasi:*` imports the C file exists to remove | [canonical ABI][cabi] | a host needs WASI 0.2 interfaces from the guest |
| memory64 | A 3 MiB input and a 256 MiB limit fit 32-bit addressing with room; memory64 costs bounds checks and is unsupported on Endive | the owner's discussion of 2026-09-29; no evidence note | inputs approach 4 GiB |
| JCS, RFC 8785 canonical JSON | No signature is computed over our JSON and the fixtures compare by value; canonical form has no consumer here (R34) | [0.7 API][api07] | our JSON is ever signed or hashed |
| jco's WASI 0.2 glue as the JS package | 202,031 to 236,337 B of generated glue for the WASI shims; with no WASI imports left, jco's glue for the component is 63,523 B minified and costs 8 to 11 ms at start | [wasm bake-off §8, §9][wasmbake]; [canonical ABI final][cabifinal] | — |
| Protobuf, CBOR or FlatBuffers as the ABI encoding | Not measured. The 0.7 contract is already JSON (canonical JSON, compared by value in `cases.json`); ABI v1's JSON out cost nothing measurable against the earlier bridge, and a binary codec would add a decoder to every host | [ABI v1][abi]; [0.7 API][api07] | — |
| Executing the server from memory (`memfd_create` + `fexecve`) | Pure Java cannot do it, and security tools treat fileless execution as malware behaviour | R17 of 2026-09-25 (git history of this file); no evidence note | — |
| `HttpURLConnection` as the server engine's client | Tried on 2026-10-02 and reversed on 2026-10-03 (R17). On Java 8 a 401 `Basic` challenge gets the default `Authenticator`'s credentials, 20 connections an attempt, with no per-connection switch; the JDK resends a POST inside each attempt (6 requests where the engine means 3); SOCKS from a `ProxySelector` still applies on Java 8 and for `https`; 8 lines more than the hand-written client | [HttpURLConnection][huc]; [HTTP client options §1, §4][httpopt] | — |
| Apache HttpClient 5 (5.6.4) as the server engine's client | The strictest parser compared, but Spring Boot pins httpclient5 for every app that uses it: 5.1.4 in Boot 2.7, the Java 8 line, lacks `ConnectionConfig` and `DetachedSocketFactory`, and Boot 3.5's versions are inside two advisories' ranges. Only a shaded copy avoids that, and then each HttpClient 5 advisory is a release of this artifact against Central's five a month. Unsafe defaults to turn off: a 307 carried the token to another host, content decoding loads JNI codecs found on the classpath, a body read to the close is accepted; SLF4J debug logging prints the token and the receipt; `NO_PROXY` only through `@Internal` API; 2.3 MB of classes | [HTTP client options §1, §4][httpopt] | the hand-written client's parsing outgrows one server's wire contract |
| A stdio transport for the managed child | Saves the transport's share only: a pipe round trip costs 25 to 32 µs against 52 to 63 µs for a loopback HTTP exchange, about 30 µs of a 2.2 ms g5 call. Costs a framed protocol with request ids and its own status codes in Rust and Java, and `ServerSource.url` still needs HTTP, so two transports would do one job | [HTTP client options §3][httpopt] | — |
| A public per-call `now` | Dropped in 0.7: the `Config` clock covers the chain fallback and `request_date`. The ABI carries `now-ms` per call, so adding it later is additive | [0.7 API][api07], Dropped | a user needs it |
| A handle-based ABI (verifier handles across the boundary) | Handles are state a caller can double-free or share across threads; the measured ABI passed with no verifier state at all, and the instance is the verifier (R23) | [ABI v1][abi]; root THREAT-MODEL.md §5 (C ABI handles) | — |
| DER input | Apple's endpoint and clients carry base64; ABI v1 took base64 only, and 0.7 dropped the DER overload. The cap then admits at most 2,359,296 bytes of DER | [ABI v1][abi]; [0.7 API][api07], Dropped | an overload is wanted; it is additive |
| Fastly Compute JS and Akamai EdgeWorkers as targets | Neither can run WebAssembly | [rust-core spikes][spikes], "Findings from outside the container" | they gain WebAssembly |
| Pruning the pinned roots back to two | Apple commits to no single root for either path; the third root is insurance against re-anchoring | PLAN.md D15 | — |
| A WIT `limits()` function for the input length | Moves the WIT to 0.2.0 and all eight hosts with it, for a number `init`'s answer carries (R42) | the owner's decision 2a, 2026-10-02; no evidence note | — |
| A CI check that the hosts' copies of the input length equal the core's | Keeps seven copies and adds one more place to keep in step (R42) | the owner's decision 2a, 2026-10-02; no evidence note | — |
| Reading a JWS's environment from the top-level claim only | Every App Store Server Notification would answer null: Apple puts its environment in `data` or `summary` (R42) | the owner's decision Q19, 2026-10-02; no evidence note | — |
| Keeping the per-language environment helpers | Nine copies of one rule, seven in packages that may hold none (R42) | the owner's decision Q19, 2026-10-02; no evidence note | — |
| RustCrypto `der` for the tests' ASN.1 reading | Reads DER only, so it cannot open Apple's or Xcode's receipts, which are BER (indefinite lengths, constructed `OCTET STRING`s) (R43, option A) | the owner's decision Q18, 2026-10-02; [asn1-rs in the tests][asn1rs] | — |
| OpenSSL's ASN.1 API from the tests | Raw FFI with no safe Rust API over it: `unsafe` code in the tests, heavier than a parser crate for a job a safe crate does (R43, option B) | the owner's decision Q18, 2026-10-02; no evidence note | — |
| Keeping the tests' hand-written BER reader | 391 lines of the core's pre-OpenSSL reader kept for the tests alone, an ASN.1 parser the project would maintain (R43, option C) | the owner's decision Q18, 2026-10-02; [asn1-rs in the tests][asn1rs] | — |
| A frozen 0.7.x jar as the only oracle | Diverges from the core wherever the core changes on purpose; superseded by the maintained implementation (R33) | R8 history | — |
| wasm-bindgen | Needs `wasm32-unknown-unknown`, where `openssl-sys` 0.9.117 fails with 20 × E0432 | [CMS everywhere §3][cms] | the core stops linking C |
| Emscripten | Works on 7 hosts, with legacy exceptions, about 18 MB of initial memory and 12.8 to 78.9 KB of glue | [wasm bake-off §7][wasmbake] | — |
| `wasm-opt` in the release | 25% smaller raw, no speed change beyond noise, a second optimiser to re-prove every release | [wasm speed §4][speed] | module size matters |
| OpenSSL `enable-ec_nistp_64_gcc_128` | JWS 35% faster on Node, 2.4 to 3.4 times slower on Endive; one module serves every host | [wasm speed §2][speed] | — |
| AWS-LC, LibreSSL, pure Rust as the substrate | See R21's options table | [substrate bake-off][substrate]; [follow-up][followup] | — |
| Keeping the hand-written US Pacific rules and calendar | Correct (0 disagreements with five IANA-derived sources, 1900-2100), but it is calendar code the project maintains, and a change in US daylight-saving law would be a code change (R38) | [Pacific time-zone crates][pactz] | — |
| chrono-tz for `_pst` | Its zone filter reaches the build script only from the shell environment, never from `.cargo/config.toml` under `--manifest-path`, nor for a crates.io consumer: 935 KB unfiltered with an opaque `Tz` | [Pacific time-zone crates][pactz] | — |
| A POSIX TZ rule (`PST8PDT,M3.2.0,M11.1.0`) | Wrong for every daylight-saving season 1900-2006 (19.8 million minutes) | [Pacific time-zone crates][pactz] | — |
| A TZif file through `include_bytes!` (jiff or tz-rs) | A 2.8 KB binary in git, refreshed by hand from each tzdata release, and a TZif parser in the module: +31 KB with tz-rs, +303 KB with jiff's `TimeZone::tzif` | [Pacific time-zone crates][pactz] | — |
| Keeping the hand-written JSON reader | 370 lines of grammar and three bounds the project maintains, for documents `serde_json`, already in the build, reads; the bounds prevented no blow-up, since both readers take a long name, number or string in linear time (R40) | [serde_json][jsonserde] | — |
| Keeping .NET's hand-written JSON reader and writer | 610 lines of grammar and escaping the package maintains, for answers `System.Text.Json` reads; it existed only to keep netstandard2.0 free of a package dependency (R41) | [.NET JSON][stjout] | — |
| Keeping `aprv-wire`'s hand-written JSON writer | An escaper and object builder the project maintains, for output `serde_json`, already in the build, writes byte for byte the same; a test pins a fully populated answer to the old writer's text (R40, amended 2026-10-02) | `rust/bindings/wire/src/lib.rs`, its tests | — |
| `serde_json` variant A, `Map<String, Value>` | Builds a tree of unsigned input at up to 126 times its size: 396 MB for one 3 MiB request and 25 MB for one JWS segment, against 521 bytes for the map of raw values (R40) | [serde_json][jsonserde] | — |

[abi]: ../evidence/2026-09-26-wasm-abi-v1.md
[cabi]: ../evidence/2026-09-29-canonical-abi-spike.md
[cabifinal]: ../evidence/2026-09-29-canonical-abi-final.md
[enumlift]: ../evidence/2026-11-02-abi-0.2-enum-lift.md
[revsurvey]: ../evidence/2026-11-05-apple-revocation-survey.md
[revmerge]: ../evidence/2026-12-18-revocation-merge-with-main.md
[revreview]: ../evidence/2026-12-22-revocation-review.md
[revshapes]: ../evidence/2026-12-18-revocation-merge-with-main/list-shapes/README.md
[api07]: ../design/0.7-api.md
[cms]: ../evidence/2026-09-26-openssl-cms-everywhere.md
[dotnet]: ../evidence/2026-09-26-dotnet-wasmtime.md
[endive]: ../evidence/2026-09-26-endive-build-time-jvm.md
[followup]: ../evidence/2026-09-26-substrate-followup.md
[modes]: ../evidence/2026-09-27-wasm-execution-modes.md
[musl]: ../evidence/2026-09-27-static-musl-server.md
[payload]: ../evidence/2026-09-26-openssl-asn1-payload.md
[pyfinal]: ../evidence/2026-09-27-python-runtime-final.md
[pyopt]: ../evidence/2026-09-27-python-runtime-options.md
[pydirs]: ../evidence/2026-10-04-python-platformdirs-floor.md
[pywt]: ../evidence/2026-09-26-python-wasmtime.md
[ruby]: ../evidence/2026-09-26-ruby-wasmtime.md
[server]: ../evidence/2026-09-26-aprv-server.md
[speed]: ../evidence/2026-09-26-wasm-speed.md
[spikes]: ../evidence/2026-09-25-rust-core-spikes.md
[substrate]: ../evidence/2026-09-26-security-substrate-bakeoff.md
[swift]: ../evidence/2026-09-26-swift-wasmkit.md
[wasmbake]: ../evidence/2026-09-26-wasm-architecture-bakeoff.md
[wasmi]: ../evidence/2026-09-27-wasmi-security-review.md
[corefix]: ../evidence/2026-09-29-core-review-fixes.md
[javar3]: ../evidence/2026-09-29-java-align-round3.md
[javabc3]: ../evidence/2026-10-05-java-bc-round3.md
[vendored4]: ../evidence/2026-09-30-rust-openssl-vendored-4-upstream.md
[pactz]: ../evidence/2026-10-01-pacific-tz-crates.md
[jsonserde]: ../evidence/2026-10-01-json-serde.md
[stjout]: ../evidence/2026-10-02-dotnet-stj-output.md
[huc]: ../evidence/2026-10-02-java-httpurlconnection.md
[httpopt]: ../evidence/2026-10-02-java-http-options.md
[asn1rs]: ../evidence/2026-10-03-rust-tests-asn1-rs.md
[dupchecks]: ../evidence/2026-10-05-core-drop-duplicate-checks.md
[redundant]: ../evidence/2026-10-05-core-drop-redundant-bounds.md
[reader]: ../evidence/2026-10-05-x509-reader-kept.md
[walk]: ../evidence/2026-10-06-core-walk-counter.md
[receiptfields]: https://developer.apple.com/library/archive/releasenotes/General/ValidateAppStoreReceipt/Chapters/ReceiptFields.html
[fracforum]: https://developer.apple.com/forums/thread/663119
[javaparse]: ../evidence/2026-10-05-java-presignature-parse-cost.md
[twosigners]: ../evidence/2026-10-06-verifyreceipt-two-signerinfos.md
[digestcost]: ../evidence/2026-10-13-java-digest-cost.md
[pretrust]: ../evidence/2026-10-13-java-pretrust-reencoding.md
[pretrustshape]: ../evidence/2026-10-13-java-pretrust-shape.md
[oidtables]: ../evidence/2026-10-13-java-oid-tables.md
[octscan]: ../evidence/2026-10-14-core-october-cost-scan.md
