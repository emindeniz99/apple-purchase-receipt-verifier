# The surface: the 0.7 API, unchanged

Status: **accepted**, rewritten on 2026-09-28. The owner's rule from
2026-09-25 still stands:

> The binding generator must never become the architecture.

Since the Wasm-first basis (DECISIONS.md R22) there is no generator at
all. The surface is the public API that 0.7.0 already ships in nine
languages, specified in [docs/design/0.7-api.md][api07] and implemented
for reference in `java/src/main/java/.../{Config,Verifier,DefaultVerifier,Reason}.java`.
0.8.0 changes what sits under that API, not the API. This file says what
the surface is, where each part lives in the Rust crates, and how CI
proves every host keeps it.

## 1. Three layers, one direction

```text
wrappers            Java (-wasm), JS, Go, Python, Swift, Ruby, .NET, PHP;
                    rust/ffi (C ABI); aprv-server
      │  own loading, pooling, idiom, the clock read; no policy, no parsing
      ▼
aprv-abi / aprv-wire   the canonical-ABI exports (WIT); the 0.7 canonical JSON bytes
      ▼
aprv-surface        the 0.7 model: operations, Reason, payloads, Failure, roots
      │  depends on the core only; no generator, no runtime, no wire format
      ▼
aprv-core           every security decision (with aprv-openssl's path.rs)
```

- **The core** parses, verifies and decides.
- **The surface** names the 0.7 concepts once, in plain Rust, with checked
  conversions. It holds no crypto, no parsing, no policy.
- **The wire** writes the surface's values as the JSON that 0.7 defines,
  and reads `init`'s configuration.
- **Wrappers** present the API in one language: names, idiomatic types,
  the clock read, instance pooling, trap recovery. Nothing else.

Reviewing security means reviewing the core and its OpenSSL adapter,
`aprv-openssl`. The adapter is not policy-free: its path validation,
`rust/openssl/src/path.rs`, holds the anchor waivers, the per-anchor runs
and which run's problems are reported, and the narrowing of the
certificate bag, so it is part of the trust-policy review boundary. They
live there because each sets up one `X509_verify_cert` run, and the
waivers run inside OpenSSL's C verify callback, whose `unsafe` code
stays in the adapter (ARCHITECTURE.md §1). Reviewing a wrapper is
mechanical: read the clock, move bytes in, move JSON out, map the
outcome.

## 2. Setup and the three operations

As in [0.7-api.md][api07], "Setup":

```java
Config.defaults()                       // the three pinned Apple roots + Clock.systemUTC()
Config.builder().roots(...).clock(...).build()
Verifier.create(config)                 // throws at startup, never later
  VerificationResult<ReceiptPayload> verifyReceipt(String base64)
  VerificationResult<JsonPayload>    verifySignedData(String jws)
  String                             verifyReceiptEndpoint(Environment env, String requestJson)
```

Each language spells these in its own idiom; the 0.7 table of ports
("The other ports") gives the result form, clock type, data types and id
type of each, and 0.8.0 keeps every row. Each package builds a `Config`
in its language's idiom: Java's `defaults()` and `builder()`, Rust's
`Config::default()` and `Config::builder()`, Go's
`NewConfig(ConfigOptions{...})`, Swift's `Config(roots:clock:)`, Node's
`createConfig({...})`, Python's `Config(roots=..., clock=...)`, Ruby's
`Config.new(roots:, clock:)`, PHP's and .NET's
`new Config(roots: ..., clock: ...)`; the Java-shaped duplicates in
Python, Ruby, PHP, .NET, Go, Swift and Node went in 0.8 (DECISIONS.md
R41).

- **No policy parameter.** No bundle id, environment filter, app Apple id
  or device id. The environment of `verifyReceiptEndpoint` is which of
  Apple's two URLs the call imitates.
- **The environment is an answer, not a helper.** A verified receipt or
  JWS states the environment it names, `ReceiptPayload.environment()` and
  `JsonPayload.environment()` in Java's spelling (`environment()` on both
  payloads in Rust): Production, Sandbox, or null when Apple's value names
  neither. The core reads a receipt's from `receipt_type` and a JWS's
  from the first of the top-level `environment`, `data.environment` and
  `summary.environment` that is present; the Java implementation reads
  them by the same rule, and the Wasm hosts take the module's answer. No
  package has a public mapping helper (`fromReceiptType`,
  `fromJwsEnvironment` and their twins went in 0.8; DECISIONS.md R42).
  Whether to accept an environment is the caller's decision.
- **No per-call time in the 0.7 API.** The `Config` clock is read once
  per call by the wrapper and crosses the ABI as `now-ms`
  (ARCHITECTURE.md §6). The Rust core alone adds a per-call form beside
  it: `verify_receipt_at`, `verify_signed_data_at` and
  `verify_receipt_endpoint_at` (and their `_bytes` variants) take
  `now_ms` and never read the `Config` clock, which matches the WIT's
  per-call `now-ms`. `aprv-surface` calls them with the wrapper's
  `now_ms` (DECISIONS.md R24).
- **A root is a root.** Every caller-pinned anchor must sit above the
  WWDR intermediate, as Apple's three roots do. The core looks for the
  intermediate below the anchor (the receipt's marker check, and the JWS
  path of leaf, `x5c[1]`, anchor), so an anchor that is the intermediate,
  or below it, never verifies. Pinned beside its root, the intermediate
  makes the order of the roots decide whether a genuine input verifies
  and which reason a refusal gives. Nothing refuses such an anchor at
  setup; every case fails closed (DECISIONS.md R39).
- **Startup failures** stay where 0.7 puts them: an empty root set is
  refused by `Verifier.create`; bundled roots that do not parse fail
  `Config.defaults()`. A revocation setting the core refuses (a list
  that is not Apple's or is older than the built-in one, an added issuer
  that does not qualify, a malformed `distrust` entry) fails
  `Verifier.create` too. A Wasm host adds two of its own at `create`: an
  ABI mismatch, and a configuration `init` refuses.
- **The verify methods never throw for any input.** A null or empty input
  string is `MALFORMED`; a null `Config` or `Environment` is the
  language's programmer error. A trap or a server failure is
  `INTERNAL_ERROR` (21009 at the endpoint), with the category kept in the
  cause (ARCHITECTURE.md §4).
- **`Config` is exactly 0.7's** in every package, the Java `-wasm`
  artifact included, plus the three revocation settings of 0.14.0
  (`revocationLists`, `revocationIssuers`, `distrust`;
  [revocation.md][revocation] §4, §9). The engine of that artifact is a
  second argument to `Verifier.create`, never a `Config` field
  (DECISIONS.md R25). Each `Verifier` also reports `revocationUrls` and
  `revocationValidUntil`, read from `init`'s answer, never computed by
  the wrapper.

## 3. The nine reasons

`MALFORMED`, `TOO_LARGE`, `INVALID_SIGNATURE`, `UNTRUSTED_CHAIN`,
`INVALID_CERTIFICATE`, `INVALID_CERTIFICATE_PURPOSE`, `UNREADABLE_PAYLOAD`,
`INTERNAL_ERROR` and, since 0.14.0, `CERTIFICATE_REVOKED`. Their meanings,
the rule for which failure a parse problem gets, and the endpoint's status
table (0, 21002, 21003, 21007, 21008, 21009) are in [0.7-api.md][api07],
"Result" and §3. `Reason.java` carries the same text as Javadoc.
`CERTIFICATE_REVOKED` is appended last in every package, travels as that
string on the wire, and answers 21003 at the endpoint; when it is given
and why are in [revocation.md][revocation] §3 (DECISIONS.md R47). 0.8.0
added no reason; until 0.14.0 this section said a revoked certificate
would be `INVALID_CERTIFICATE`, which R47 reversed.

## 4. Payloads and the canonical JSON

[0.7-api.md][api07] §1 defines `ReceiptPayload` and `InAppPurchase`, their
decode rules, and "Our JSON"; §2 defines `JsonPayload`, whose `json()` is
the verified payload exactly as signed. What the Wasm hosts depend on:

- `ReceiptPayload.toJson()` is **the same value, not the same bytes**:
  valid UTF-8 JSON whose parsed value equals the one the rules define.
  The Rust core's `ReceiptPayload::to_json()` writes one fixed byte form,
  the only writer of a receipt's JSON in Rust; aprv-wire puts those bytes
  in the verified answer unchanged, and the C ABI returns them. A wrapper
  may hand them through or re-encode them with its language's encoder.
- 64-bit ids are JSON strings; dates are epoch-millisecond numbers; bytes
  are padded standard base64; a missing field is `null`; unknown
  attributes are an object keyed by the decimal type, values in receipt
  order.
- `JsonPayload` crosses the ABI as a JSON string holding the signed
  payload's bytes, so no host re-serialises Apple's claims.
- A verified answer carries the environment beside the payload, never
  inside it: `{"verified":true,"payload":...,"environment":...}`, the
  value `"Production"`, `"Sandbox"` or `null`. The payload's JSON is 0.7's
  unchanged (DECISIONS.md R42).
- The endpoint's answer crosses as Apple's response JSON, byte for byte.
- **Rust departs from 0.7's "public constructors" rule** (owner,
  2026-11-01). In the core crate a `ReceiptPayload`, `InAppPurchase`,
  `JsonPayload` or `Failure` is built only by the `Verifier`: the two
  receipt structs are `#[non_exhaustive]` without `Default`, and
  `JsonPayload::new` and `Failure::new` are crate-private, so a value of
  these types in a caller's code passed verification. The library's own
  tests build them through `__internal` under the `test-seams` feature.
  `aprv-surface` hands out the core's `ReceiptPayload`, `InAppPurchase`,
  `JsonPayload` and `Failure` themselves, so the bindings hold no copy of
  any verdict type and the same rule reaches them; `aprv-wire`'s tests
  build values through the same seams.

## 5. The bounds

Every bound in [0.7-api.md][api07], "Bounds", is owned by the core and
none is configurable: the receipt's base64 and the endpoint body at
3,145,728 UTF-8 bytes, the JWS at 262,144, ASN.1 nesting 32, 10
embedded certificates, 4 SignerInfos. The path length has no bound of its
own since 2026-10-12 (Q126 b): the certificate cap bounds it.
JSON has no bound of its own in the core since 2026-10-01: a value nobody
reads is skipped, not built, within the size caps (DECISIONS.md R40);
Java reads JSON under Jackson's default bounds. Wrappers add none, and keep no copy of
a cap: `init` answers `{"ok":true,"max_input_bytes":N}`, `N` one over the
largest cap (3,145,729), and a host cuts an input to `N` bytes before it
enters the module, so the module still sees one over its cap and answers
`TOO_LARGE` itself (DECISIONS.md R42). `aprv-server` adds one transport
rule: an HTTP body of `N` bytes or more reaches the module cut to `N`,
and the module's answer, its own size refusal, is sent with HTTP 413,
the status Apple's endpoint gives such a body ([aprv-server §1][server];
DECISIONS.md R34, amended 2026-10-02; R42).

## 6. The contract: `fixtures/cases.json` schema v3

- Every case is validated by `fixtures/cases.schema.json` and is one of
  five operations: `verifyReceipt`, `verifySignedData`,
  `verifyReceiptEndpoint`, `decodeBase64` and, since schema v3 (0.14.0),
  `buildConfig`, which builds a configuration with revocation settings
  and checks that it is refused, or the two values the verifier reports
  ([revocation.md][revocation] §10). A verify or endpoint case may carry
  a `revocation` object beside its roots.
- A case's `config.trustedRoots` is either the defaults or registered
  trust-anchor fixtures; its top-level `clock.now`, when present, is the
  instant the `Config` clock answers. A Wasm host expresses both through the
  public API: the roots go into `Config` and so into `init`, and the
  clock becomes `now-ms`. The ABI v1 spike's test-only operations (op +
  256, anchors and a pinned clock in the envelope) are therefore not part
  of the ABI ([ABI v1][abi], open questions; [canonical ABI][cabi]).
- A `oneOf` case lists the outcomes a port may give, at the endpoint the
  `/status` values; `INTERNAL_ERROR` is never among them, and no exception
  or panic may escape. 59 cases (on 2026-11-04) carry
  `maxMillis` 2,000, measured after one warm-up call of the same case.
- `decodeBase64` cases call the `receipt-data` and `x5c` decoders
  directly. In the core they run as today. Through a host, a
  `receipt-data` text runs through VERIFY_RECEIPT and must land on its
  group's side of the rule, as all 167 texts did through op 1 in the ABI
  spike ([ABI v1][abi]); an `x5c` text needs a JWS whose header carries
  it, which Phase 1 builds for the runners.

## 7. Enforcement

- **Every host runs every case, as one test each,** as every port does
  today. A runner also asserts that every case id in the file ran.
- **The Java `-wasm` artifact runs them once per engine:** Endive, and the
  server engine (on Java 8 in the `java-wasm-runtime-8` leg, and on a
  current JDK).
- **The main Java artifact runs them** as it does today; with the core
  running them too, a case both pass is where the two implementations
  agree (DECISIONS.md R33).
- **The C ABI** runs them through its C++ and ctypes harnesses, and
  `aprv-server` through its HTTP routes and its CLI. The C ABI has no
  way to pass revocation settings (it gained only the reason code 17), so
  its harnesses can run only the cases that set none.
- **ABI tests.** The ABI tests of the canonical-ABI final round, plus
  each facade's own, run on every host ([canonical ABI final][cabifinal];
  ARCHITECTURE.md §9).
- **Reason parity.** Each wrapper's test lists its reason names and
  compares them with the surface's nine.
- **The corpus** (1,179 rows plus 5,000 mutants) runs on every change
  through a trap-on-anything host and through the built Endive jar, byte
  for byte against native (ARCHITECTURE.md §9).

## 8. How the crates map onto the surface

| 0.7 concept (Java spelling) | `aprv-surface` | `aprv-wire` / the WIT |
|---|---|---|
| `Config.roots()` | `Vec<Vec<u8>>` of roots, each DER or PEM (the core tells them apart), empty = the three compiled-in Apple roots | `init(config-json: list<u8>)`: `{"roots":["<base64 DER or PEM>", ...]}`, or `{}` for the compiled-in roots (an empty list is refused); answers `{"ok":true,"max_input_bytes":N}` or `{"ok":false,"message":...}` |
| the input length a host hands over | `MAX_INPUT_BYTES`, the core's largest cap plus one | `"max_input_bytes"` in `init`'s answer |
| `Config.clock()` | not modelled: the wrapper reads it, and `now_ms` reaches the core's `_at` methods | `now-ms: s64`, the first argument of each verify export (every wrapper refuses a clock before 1970 itself) |
| `verifyReceipt(base64)` | `verify_receipt(&[u8], now_ms)` | `verify-receipt(now-ms, receipt-base64: list<u8>)` |
| `verifySignedData(jws)` | `verify_signed_data(&[u8], now_ms)` | `verify-signed-data(now-ms, jws: list<u8>)` |
| `verifyReceiptEndpoint(env, body)` | `verify_receipt_endpoint(Environment, &[u8], now_ms)` | `verify-receipt-endpoint(env: environment, now-ms, request-json: list<u8>)` |
| `Environment` (2) | the core's `Environment` (2), re-exported | `enum environment { production, sandbox }`, discriminants 0 and 1 to a hand-rolled host; the module reads the low 8 bits, so any other low byte traps and 256 is production (DECISIONS.md R46) |
| `ReceiptPayload.environment()`, `JsonPayload.environment()` | the core's `ReceiptPayload::environment()` and `JsonPayload::environment()` | `"environment":"Production"`, `"Sandbox"` or `null` beside `"payload"` |
| `Reason` (8) | the core's `Reason` (8), re-exported, with `as_str()` | `"reason":"<TOKEN>"` |
| `Failure` (reason, message, cause) | the core's `Failure`, re-exported: `reason()`, `message()`, and a `source()` no boundary carries | `{"verified":false,"reason":...,"message":...}` |
| `ReceiptPayload`, `InAppPurchase` | the core's own types, re-exported: records of `Option<String>`, `Option<i64>`, `Option<bool>`, `Vec<u8>`, lists; unknown attributes as the core's `BTreeMap<u32, Vec<Vec<u8>>>`, ascending by type, values in receipt order | 0.7's "Our JSON" |
| `JsonPayload.json()` | the core's `JsonPayload`, re-exported: `json()`, the signed text | a JSON string |
| `VerificationResult<T>` | `Result<T, Failure>` | `{"verified":true,"payload":...,"environment":...}` or the failure |

Conversion rules carried over from the 2026-09-25 surface audit:

- No unsigned integers on the surface; ids are `i64`, since a hostile
  ASN.1 INTEGER can be negative ([0.7-api.md][api07], the other ports).
  The one exception is an unknown attribute's type, the core's `u32`,
  which the core bounds to the `i32` range and the wire writes as a
  decimal key.
- `TryFrom` wherever a value can fail to fit, `From` only when it is
  total; `clippy::cast_*` denied. A conversion failure becomes
  `INTERNAL_ERROR` and never a success.
- The core's `cause` chain (`Failure::source()`) is Rust-only; the wire
  and the C ABI write the reason and the message and nothing else.
- Every type in the table's middle column is the core's own, re-exported:
  the surface adds the byte inputs, the `now_ms` argument and
  `MAX_INPUT_BYTES`, and copies no type.

## 9. Layering, checked

`tools/check-layering.mjs` reads `cargo metadata` for the workspace and
fails when:

1. the core's graph contains a binding-generator or Wasm-runtime crate
   (`wasm-bindgen*`, `js-sys`, `pyo3*`, `jni*`, `napi*`, `wasmtime*`,
   `wit-bindgen*`, `cbindgen`, `serde_derive`, and the generators of
   DECISIONS.md's rejected table); `wit-bindgen` belongs to `aprv-abi`
   alone;
2. the surface's graph contains anything outside the core's, or
   `serde`/`serde_json`;
3. a boundary crate (`aprv-abi`, `rust/ffi`) depends on the core, its
   adapter or OpenSSL directly, instead of through the surface and the
   wire;
4. `unsafe` appears outside `aprv-openssl`, `aprv-abi`, `rust/ffi` and
   `aprv-server`, or a crate that must carry `#![forbid(unsafe_code)]`
   lacks it;
5. the core has a module named `asn1`, `x509`, `cms`, `chain` or
   `crypto`, or an ASN.1, X.509 or signature crate in its graph (R21);
6. `ASN1_get_object`, OpenSSL's TLV header decoder, appears in the
   core's code, or in the adapter's outside its header walk
   (`rust/openssl/src/walk.rs`, which decodes no value; `src/sys.rs` may
   only declare it).

cargo-deny adds a second guard on rule 1. The C ABI keeps its
`catch_unwind` source test and gains `deny(improper_ctypes,
unsafe_op_in_unsafe_fn, ffi_unwind_calls)`, Clippy's
`undocumented_unsafe_blocks`, and an exported-symbol allowlist.

## 10. What stays in the core, whatever a wrapper wants

Certificate-chain verification, root selection and pinning, Apple's
marker OIDs, signature algorithms, receipt parsing, strict base64, JWS
parsing and validation, signed-date and validity-window policy, input
caps and the input length a host hands over, JSON reading rules,
unknown-attribute handling, the environment a receipt or JWS names, the
verifyReceipt status mapping (21007, 21008), and the reason vocabulary. A wrapper that
implements any of these has failed the architecture, even when its output
agrees. The one exception by design is the Java implementation, which is
a second implementation, not a wrapper (DECISIONS.md R33).

[api07]: ../design/0.7-api.md
[revocation]: ../design/revocation.md
[abi]: ../evidence/2026-09-26-wasm-abi-v1.md
[cabi]: ../evidence/2026-09-29-canonical-abi-spike.md
[cabifinal]: ../evidence/2026-09-29-canonical-abi-final.md
[server]: ../evidence/2026-09-26-aprv-server.md
