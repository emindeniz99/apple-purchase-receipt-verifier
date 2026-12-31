# Threat model

What this library defends against, by what mechanism, and which test proves
each line. Sections 1 to 5 are the verification algorithm: what a hostile
receipt or JWS can try and why it fails. Sections 6 to 10 are where that
algorithm runs in 0.8.0 — one Rust core, compiled to `aprv.wasm` and hosted
by eight wrappers or by `aprv-server` — and what an attacker can do to a
wrapper, the module and the server. Section 11 is what the adversarial
reviews of the core found and what was fixed.

The algorithms are in [PLAN.md](./PLAN.md) §2 and the decisions in PLAN.md
§0. Reporting a vulnerability: [SECURITY.md](./SECURITY.md). Why the project
exists and what verification does *not* prove: [INTENT.md](./INTENT.md). The
plan behind 0.8.0, with the reasoning for each choice, is in
[docs/rust-core/](./docs/rust-core/README.md); its own threat model,
[docs/rust-core/THREAT-MODEL.md](./docs/rust-core/THREAT-MODEL.md), carries
the per-host detail this file summarises. Vectors are cited by id from
[`fixtures/cases.json`](./fixtures/cases.json), the language-neutral file
the Rust core and the Java implementation both answer and every package
runs; where no shared vector exists a test file is cited and the gap is
named.

## 1. Assets and trust boundaries

The library is a pure function from bytes to a verdict. It opens no socket,
reads no file at verification time, and consults no operating-system trust
store (PLAN.md D12, D16). Assume every byte of the following is chosen by the
attacker:

| Input | Entry point |
|---|---|
| A legacy PKCS#7 receipt, as the base64 string a client sends as `receipt-data` | `Verifier.verifyReceipt(base64)` |
| Compact JWS (transaction, app transaction, renewal info, notification) | `Verifier.verifySignedData(jws)` |
| The `x5c` chain, and the certificates in a receipt's CMS `SignedData` | reached from the above |
| A whole `verifyReceipt` JSON request body | `Verifier.verifyReceiptEndpoint(environment, requestJson)` |
| Any request to an `aprv-server` a client can reach | its HTTP routes, bounded by the token when one is set (§9) |
| Revocation lists the host downloaded: anyone on the network path can replace, replay or withhold them | `Config` `revocationLists`, read when the verifier is built (§3.10) |

Trusted input comes from the integrator, not the network: the three pinned
Apple roots in [`certs/`](./certs) (PLAN.md D15), compiled into the Rust
core from its copy in `rust/certs/` and into the Java implementation as
constants, never read from disk at call time; or roots the caller puts in
its `Config` instead at their own risk (PLAN.md D12); the built-in
revocation list (`certs/revocations.json`) and the two WWDR certificates
that sign Apple's intermediate lists, compiled in the same way and pinned
by SHA-256; the caller's `distrust` entries and added revocation issuers;
and the `Config` clock, used for the chain instant only when the payload
carries no usable date of its own, for `request_date` at the endpoint, and
to judge a `certificateHold` entry's list fresh (§3.10). Nothing trusted derives
from anything attacker-controlled. The third certificate in `x5c` in
particular is parsed but never trusted: only the intermediate being signed
by a pinned anchor counts (PLAN.md §2.1 step 4).

What we build is trusted like code, and each piece is pinned: `aprv.wasm`
(every Wasm package checks its copy against a SHA-256), the `aprv-server`
binaries (the Java server engine and PHP's installer check a pinned
SHA-256 before running one), and the precompiled code inside the server.
Section 7 says how each is made and checked.

## 2. Attacker goals

1. **Forge a purchase**: get back a payload Apple never signed.
2. **Reuse a genuine payload**: someone else's receipt, or one for another app.
3. **Downgrade the environment**: a sandbox or Xcode purchase taken as production.
4. **Replay a stale payload** after the entitlement it describes has ended.
5. **Deny service**: burn CPU or memory on a small input.
6. **Make the implementations disagree**, then route the input to the
   accepting backend.
7. **Escape the verifier**: turn a parser bug reached by a hostile receipt
   into code running in the caller's process.
8. **Swap the verifier**: make a package run a module or a server binary
   that is not the one we released.

## 3. Mitigations

### 3.1 Trust is pinned, and only pinned

Chain validation terminates at anchors the caller handed in, and no code
path can reach the platform store or the network. The Rust core reads with
OpenSSL (docs/rust-core/DECISIONS.md R21) and holds the line there: the
store holds the caller's anchors and nothing else, no default trust path,
lookup, configuration file or provider is loaded, and nothing opens a
socket (`rust/openssl/README.md`, Isolation). Inside `aprv.wasm` the core
has no file, network or environment access at all: the module imports one
function, a source of random bytes (§6). The Java implementation checks
chains with its own pinned BouncyCastle instance and never with the JDK's
PKIX or trust store. The order of the anchors does not matter, even
between two that share a subject name, and neither does the order of the
unsigned certificates bag: a certificate that carries an intermediate's
name but signed nothing on the path is never offered to the path builder,
and every certificate a SignerInfo names is tried, so a copy of the
signer's identity ahead of it, or the expired predecessor of a renewed
signer on the same key, does not decide.

*Proof.* `transaction/reject-foreign-root`, `receipt/reject-foreign-root`
(both `UNTRUSTED_CHAIN`), `endpoint/foreign-root-answers-21003`, and Apple's own
Xcode receipts rejected against the real roots
(`receipt/reject-xcode-app-receipt-against-apple-roots`,
`receipt/reject-xcode-signed-public-receipt`). That the OS store is
*unreachable* is asserted by planting a CA the platform accepts and
requiring rejection anyway: `rust/tests/trust_pinning.rs` with
`rust/openssl/tests/isolation.rs` (a planted `SSL_CERT_FILE`,
`SSL_CERT_DIR` and `OPENSSL_CONF` are ignored),
`java/src/test/.../TrustStoreIsolationTest.java`, and
`python/tests/test_trust_isolation.py`, which also checks that the roots
reaching the module's `init` are byte for byte the caller's. That no
wrapper can build a trust decision of its own is the `one-implementation`
gate (§6). Anchor order:
`receipt/verify-under-the-second-of-two-roots-sharing-a-subject` and
`transaction/verify-under-the-second-of-two-roots-sharing-a-subject`. Bag
order:
`receipt/verify-with-another-roots-same-named-intermediate-before-the-real-one-own-root-{first,second}`
and `receipt/verify-with-a-same-named-sibling-intermediate-before-the-real-one`;
signer copies: `receipt/genuine-signer-behind-a-copy-of-its-identity-does-not-crash`
and `receipt/accept-a-renewed-signer-behind-its-expired-copy`.

### 3.2 Marker OIDs stop the wrong-purpose certificate

Chaining to a pinned Apple root is not enough: any Apple developer's own
distribution leaf chains through the same WWDR intermediate. So the JWS leaf
must carry `1.2.840.113635.100.6.11.1` and the intermediate
`1.2.840.113635.100.6.2.1` with `CA: true`, and the receipt signer leaf must
carry `1.2.840.113635.100.6.11.1` and, since 0.7, its intermediate
`1.2.840.113635.100.6.2.1` as well. Both are checked after chain validation
so a foreign chain still reports `UNTRUSTED_CHAIN` first (PLAN.md D13, §2.1
step 3, §2.2 step 3). *Proof:* `transaction/reject-leaf-without-apple-marker-oid`,
`transaction/reject-intermediate-without-wwdr-marker-oid`,
`receipt/reject-signer-without-receipt-signing-oid` and
`receipt/reject-intermediate-without-wwdr-marker-oid`, all
`INVALID_CERTIFICATE_PURPOSE`.

### 3.3 Signature over the exact bytes; the claims are the caller's

ES256 over `ASCII(header + "." + payload)` for JWS. For receipts, the CMS
signature over the content. Since 0.7 (#160) neither implementation
restricts the signer's key type, digest or signature algorithm, except
the cost refusals in §3.7 (owner
decision: a signer pinned to an Apple root and carrying Apple's marker is
trusted whatever it signs with, so a change on Apple's side cannot reject
genuine receipts; an RSA signature binds its hash algorithm in the
DigestInfo, and a weak hash helps only an attacker holding an Apple
signature over it). The content is digested as the octets that arrived,
constructed chunks joined; no implementation normalises the receipt to DER
first. One re-encoding does happen, in the Rust core: OpenSSL's
`CMS_SignerInfo_verify` re-encodes the signedAttrs (`ASN1_item_i2d` with
`CMS_Attributes_Verify`) before it checks the signature over them, so a set
the signer really signed but sent in non-DER order verifies there where
Java refuses it (docs/rust-core/DECISIONS.md R20). It is still the signer's
own signature.

Since 0.7 the library checks no claim. Bundle id, environment, app Apple id
and device binding are the caller's to compare on the payload it gets back
(docs/design/0.7-api.md, Principles), so attacker goals 2 and 3 of §2 are
defeated in the caller's code, and the library's part is to return exactly
what Apple signed. Each package README lists those checks; the environment
check accepts a set, because App Review runs production builds against
sandbox (PLAN.md D3).

A legacy receipt is verified in a fixed order, the same in the core and in
Java:

1. Decode the base64 and parse the CMS. Bad base64, trailing bytes, absent
   content, no `SignerInfo` or more than four, more than ten embedded
   certificates (Java counts them just after step 2, which never rejects,
   so the verdict is the same), and an envelope over the nesting bound
   (§3.7: the core's 32, BouncyCastle's 64 in Java) are `MALFORMED`. The
   core alone also refuses an envelope over its value budget.
2. Read the receipt creation date, attribute 12: parse the top-level
   attribute SET under the depth and value bounds into each entry's type
   and raw value, and decode only the value of the first type 12. No
   usable date means the chain is judged at the `Config` clock. This step
   never rejects. The Rust core takes it only once a `SignerInfo` names an
   embedded certificate, since only a chain needs the date, and keeps the
   parse for step 5. Java has no value bound here: it decodes every
   top-level attribute into its type and octets, within the input cap,
   and reads only attribute 12.
3. Build the chain top-down from the pinned roots at that instant, with each
   certificate's validity window, then check the marker OIDs on the signer
   and the WWDR intermediate (`UNTRUSTED_CHAIN`, `INVALID_CERTIFICATE`,
   `INVALID_CERTIFICATE_PURPOSE`).
4. Check the CMS signature with the now-trusted signer key
   (`INVALID_SIGNATURE`); at least one `SignerInfo` must verify.
5. Parse the whole payload: the core interprets the attributes step 2
   parsed, Java decodes the top-level SET a second time. A failure here is
   `UNREADABLE_PAYLOAD`.

Nothing is trusted before steps 3 and 4, so step 2 uses nothing but the
date and blames no one: an unreadable date only moves the chain instant to
the clock. The chain comes before the signature on purpose. Checking the
signature first would run the attacker's own key, with an RSA size and
exponent the attacker chose, before anything about that key is trusted,
which is CPU spent on demand for free. A failure in step 5 means a trusted
signer signed content this library cannot read: a gap in the library or a
format Apple added, not a defect of the client's request. It is therefore
`UNREADABLE_PAYLOAD`, status 21009 at the endpoint, and never `MALFORMED`,
whose 21002 would tell an app server to deny a paying user. An integrator
should alert and escalate on it, not deny. The endpoint answers the same
21009 when the receipt verifies but one of its in-app purchases
(attribute 17) does not decode, rather than a 0 with that purchase left
out of `in_app` (owner Q71, 2026-10-06; docs/rust-core/DECISIONS.md R45).

A JWS follows the same rule. Before the signature only `signedDate` (else an
app transaction's `receiptCreationDate`) is read, to pick the chain instant.
A payload that is not a JSON object is carried past the chain and signature
checks: `INVALID_SIGNATURE` if the signature fails, `UNREADABLE_PAYLOAD` if
it verifies. After that nothing is read: `verifySignedData` returns the
payload JSON as signed, so a claim of an unexpected type is a question for
the caller's parser, not a verdict. A runtime that lacks an algorithm no
input chooses (a PKIX implementation) is `INTERNAL_ERROR`. A key or
signature algorithm the certificate names keeps its input reason, because a
missing algorithm and a hostile certificate cannot be told apart there.

*Proof.* Tampering: `transaction/reject-tampered-payload` and
`receipt/reject-tampered-payload`, both `INVALID_SIGNATURE`. Order:
`receipt/reject-unreadable-creation-date-under-a-foreign-chain` (the chain
answers, not the payload), `receipt/unreadable-creation-date-decodes-to-null`,
`receipt/reject-unreadable-entry-under-a-trusted-chain`,
`receipt/reject-empty-encapsulated-content`,
`receipt/unreadable-payload-under-a-valid-signature` and the two
attribute-type ceilings (all `UNREADABLE_PAYLOAD`),
`receipt/unreadable-payload-under-a-broken-signature` (`INVALID_SIGNATURE`),
`endpoint/unreadable-payload-answers-21009` and
`endpoint/unparseable-in-app-purchase-answers-21009`. JWS:
`signed-data/unreadable-json-array-payload` and
`signed-data/unreadable-empty-payload`, and the six claim-type cases such as
`transaction/return-bundle-id-claim-as-a-number`, which verify and return
the payload as signed, with `raw/return-claims-of-any-type`. The claims left
to the caller, returned rather than judged (tag `policy-flip`):
`transaction/return-bundle-id-for-the-caller`,
`receipt/return-bundle-id-for-the-caller`,
`transaction/return-apple-official-wrong-bundle-id` (Apple's own negative
fixture), `transaction/return-environment-for-the-caller` and
`app-transaction/return-app-apple-id-for-the-caller`.

### 3.4 Environment routing fails closed

At the `verifyReceipt`-compatible endpoint only `Production` and
`ProductionVPP` receipt types count as production. Sandbox variants,
`ProductionVPPSandbox` included, `Xcode`, and a missing attribute all route as
non-production (PLAN.md D10), a tightening driven by a VPP-sandbox misroute
found in adversarial review. *Proof:* the `endpoint/*` routing cases,
including `endpoint/vpp-sandbox-receipt-on-production-answers-21007`,
`endpoint/vpp-receipt-on-sandbox-answers-21008` and
`endpoint/missing-receipt-type-on-production-answers-21007`.

### 3.5 Time: validity at signing time, freshness left to the caller

Apple's signing certificates rotate, so a receipt signed under a since-expired
certificate is still genuine. The validity window is checked at the payload's
`signedDate` (else an app transaction's `receiptCreationDate`, which is where
Apple's App Store Server Library judges one; owner Q67, 2026-10-06) or the
receipt's creation date, falling back to the `Config` clock when the input
carries none (docs/design/0.7-api.md, Setup). For a receipt, a creation date
that is empty, not an RFC 3339 `date-time` (owner, Q68, 2026-10-06), or sits
beside a top-level entry the walk cannot read counts as carried by nothing,
and the chain is judged at the clock; a repeated attribute 12 uses its first
copy. A JWS date that is not a representable instant counts as not carried the
same way. No verifier judges how old a genuinely signed payload may be: that
limit depends on the endpoint (Apple retries a server notification for days,
and a device may present an old but genuine payload), so the caller applies it
to `signedDate` or the receipt creation date, as Apple's own App Store Server
Libraries leave it to their callers (PLAN.md D5). A freshness limit would not
be replay protection either.

The module has no clock of its own. A wrapper reads the `Config` clock once
per call, before it looks at the input, and passes the value as `now-ms`;
the module uses it only where the rule above says, and to decide whether a
list holding a matching `certificateHold` entry is still fresh (§3.10), so a
caller still cannot move the validity instant of an input that carries its
own date. A clock
that throws, or answers a time before 1970, is `INTERNAL_ERROR`.

*Proof.* Signing-time validity, accepted then rejected:
`transaction/accept-historical-payload-under-expired-chain`,
`receipt/accept-historical-creation-date-under-expired-chain`,
`transaction/reject-fresh-payload-under-expired-chain`,
`receipt/reject-fresh-creation-date-under-expired-chain`. An unusable
creation date judged at the clock: `receipt/accept-missing-creation-date`,
`receipt/unreadable-creation-date-decodes-to-null`,
`receipt/reject-unreadable-creation-date-under-an-expired-chain` and
`receipt/reject-unreadable-entry-under-an-expired-chain`; the trusted test
PKI they use is valid 2024-01-01 to 2050-01-01 and the expired one 2020-01-01
to 2021-01-01, so every answer is fixed until 2050. The first copy of a
repeated date: `receipt/creation-date-twice-uses-the-first`. A dateless
payload judged at the clock, both directions:
`transaction/reject-dateless-payload-under-an-expired-chain`,
`transaction/accept-payload-without-a-signed-date`, and
`transaction/signed-date-out-of-range-falls-back-to-the-clock`. The clock
moves the verdict of a dateless receipt, both directions:
`endpoint/clock-inside-the-window-verifies-a-dateless-receipt`,
`endpoint/clock-past-the-window-rejects-a-dateless-receipt`. A CMS
`signingTime` attribute moves nothing (RFC 5652 §11.3):
`receipt/accept-a-signing-time-before-the-signers-validity`.

### 3.6 Device binding, when the caller has the device id

Since 0.7 the library takes no device id and checks no device hash. It
returns `opaqueValue`, `sha1Hash` and `bundleIdBytes` as the octets Apple
signed, so a caller holding the device id compares
`SHA1(deviceId ‖ opaqueValue ‖ bundleIdBytes)` with `sha1Hash` itself; each
package README shows it (PLAN.md D4). Optional because requiring it forces a
client change; sound because each device carries its own receipt with its
own id. *Proof:* `receipt/return-device-hash-inputs` pins the three octet
strings the hash is computed from.

### 3.7 Hostile bytes: bounds, no unbounded recursion, no trailing garbage

Both implementations apply the same bounds (docs/design/0.7-api.md,
Bounds): at most 10 certificates embedded in a receipt and
4 SignerInfos; and fixed input caps of 3,145,728 UTF-8 bytes for receipt
base64 and request bodies and 262,144 for a JWS. Java also bounds JSON
nesting, member names and numbers with jackson-core's defaults, built into
its own reader factories so a host's process-wide override does not reach
them, and refuses a Jackson below 2.16 at `Verifier.create`; the core's `serde_json` reader skips a value nobody reads with no bound
of its own, within the input caps (DECISIONS.md R40). The core also bounds
ASN.1 nesting at 32, the envelope and each attribute SET at
100,000 values, and constructed strings at six levels. Java's ASN.1
nesting bound is BouncyCastle's, 64 by default, which counts chunk
levels too; it never decodes a CRL carried inside a receipt (DECISIONS.md
R20). Readers refuse bytes after
the outermost value. Before the signer is trusted only attribute 12 of the
payload is used (§3.3): the core parses the top-level SET once, under its
value budget, into types and raw values, and Java decodes every top-level
attribute into its type and octets with no value bound, within the input
cap (residual risk below).
The attacker's bytes reach the rest of the payload grammar, the attribute
values and the in-app purchases, only under a trusted signature; a bound
hit there is `UNREADABLE_PAYLOAD`, since only a trusted signer could have
put the bytes in front of it.

In the Rust core OpenSSL decodes, and a walk over the headers alone
(`rust/openssl/src/walk.rs`) runs first: over the whole CMS envelope,
before anything is decoded, it applies the depth bound to constructed
values of every class, the value budget, and the primitive rules OpenSSL's
own decoder would apply. Only then does a shallow decode count the
certificates and SignerInfos, and only then does
`d2i_CMS_ContentInfo` build any certificate's key; no envelope reaches
either decode over a bound. The caps are the core's alone: a wrapper
copies at most one byte more than the cap into the module, so an oversized
input costs the module no memory, and adds no cap of its own. Failures
surface as the library's own result, never as a language-level crash.

*Residual risk: work inside one extension value.* The value budget counts
an `extnValue` OCTET STRING as one value, but OpenSSL decodes some
extension values before any signature is checked: a CRL's
AuthorityKeyIdentifier, issuing distribution point and entry
certificateIssuer while `d2i_CMS_ContentInfo` builds it (`crl_cb`), and a
bag certificate's extensions, subjectAltName included, the first time
the core compares it with an anchor (`X509_cmp` caches them). Only the
receipt's 3 MiB cap bounds that work. Measured in the test profile
(docs/evidence/2026-10-05-core-drop-redundant-bounds.md): one CRL whose
AuthorityKeyIdentifier holds 1,000,000 empty names (2 MB) costs about
0.6 s and 100 MiB of peak memory, and so does one bag certificate with a
2 MB subjectAltName; the receipt still verifies. Both fit under the
bounds the core had before the ten-CRL cap went, so the cost is not new.
The most CRLs the budget lets through, 11,092 minimal ones, cost about
0.1 s and 10 MiB.

*Residual risk: Java's parse before trust.* Java has no value budget, so
only the input cap bounds three costs paid before any signer is matched,
measured on OpenJDK 21 with BouncyCastle 1.86: a receipt at the 3 MiB
cap whose payload holds 195,562 tiny attributes is decoded in full at
about 0.2 s, 144 MiB of allocation and 66 MiB more peak heap than a
genuine receipt, and one unsigned attribute of 1,178,054 empty
SEQUENCEs, which anyone can append to a genuine receipt, costs about
0.19 s and 14 MiB more
(docs/evidence/2026-10-05-java-presignature-parse-cost.md). An unsigned
receipt whose eContent is a branching tree of constructed OCTET STRINGs
needs about 56 MiB more at the cap, because BouncyCastle keeps a
flattened copy of each node's subtree while it parses the envelope; Apple
sends DER, the core refuses constructed strings past six levels, and in
Java the body cap and the concurrency limit bound it as they bound the
tiny attributes
(docs/evidence/2026-10-13-java-branched-econtent-heap.md). A SignerInfo's
digest algorithm is unsigned too, and BouncyCastle digests the whole
content with it before any signature is checked, so Java refuses the
eight slow digests BouncyCastle implements, GOST R 34.11-94 among them
(about 1.2 s warm at the cap for four SignerInfos), before digesting, as
the core does for lack of an implementation; the slowest digest still
accepted, RIPEMD-160, costs about 0.2 s warm at the cap
(docs/evidence/2026-10-13-java-digest-cost.md). The signatureAlgorithm
is unsigned too: Java refuses md2WithRSAEncryption, whose MD2
BouncyCastle ran over the signed attributes before the signature was
checked (0.26 s at the cap, against 0.03 s), before anything is hashed.
RSASSA-PSS is not refused: BouncyCastle allocated its saltLength as an
array while it built the verifier (an `OutOfMemoryError` at
1,000,000,000), so Java requires the saltLength to fit the signer's RSA
key (RFC 8017 9.1.2) before anything is built. The check sits in the
content verifier provider Java hands BouncyCastle, so it sees the
algorithm about to be built rather than the label: two EAC labels reach
the same PSS verifier (DECISIONS.md R20, owner Q142 a). A genuine PSS
signature verifies. The generic composite label
(1.3.6.1.4.1.18227.2.1), defined by an individual draft from January
2020 until May 2023, names any number of parts, and
BouncyCastle built a signature check per part and streamed the whole
content into each: 15.6 s for 1,000 parts at the cap, and a
`StackOverflowError` out of `verifyReceipt` at 50,000. Java refuses it
in the same provider before anything is built (owner Q144 a); the core
has no verifier for it. Re-encoding ASN.1 to DER sorts every SET, so a
cap-sized value of nested SETs cost seconds where Java re-encoded
before trust: a
bag entry re-encoded before it was parsed (about 3 s), and a SignerInfo
issuer value that is not a string, which BouncyCastle re-encodes to hash
and compare the name (about 11 s). Java now reads bag entries as parsed
and leaves out a SignerInfo whose issuer holds anything but strings, so
each costs its parse, 0.25 to 0.9 s at the cap; the core refuses all of
them at its depth bound or value budget
(docs/evidence/2026-10-13-java-pretrust-reencoding.md). A bag entry
shaped as a certificate, or an x5c certificate, whose names or algorithm
parameters hold such a value cost 3.6 to 17 s at the cap inside
BouncyCastle's X.509 class, which encodes them as it builds, verifies
and compares the certificate, while the receipt still verified; Java now
passes over a certificate whose names hold anything but strings or whose
parameters hold a SET before converting it, so it costs about its parse
(0.4 to 0.85 s, up to 1.1 s at 50 deep). The first version of that
check missed a SET inside an EXTERNAL's data value descriptor, in a
certificate's or a SignerInfo's algorithm parameters, which review
found (2.9 to 8.8 s at the cap, the receipt accepted); it reads the
descriptor since. Nested SEQUENCEs with no SET still cost up to
about 3 s at the cap, bounded by BouncyCastle's parser depth of 64.
A certificate's own RSASSA-PSS
label threw `OutOfMemoryError` from a 3.5 KB receipt or a 2.3 KB JWS at
a saltLength of 2,147,483,647, and a saltLength the issuer's RSA key
cannot hold (RFC 8017 9.1.2) is now refused before anything is built,
as is a negative one, which review found: BouncyCastle reads only the
low 32 bits, so -3,294,967,296 allocated 1,000,000,000 bytes (an
`OutOfMemoryError` at `-Xmx1g` in about 1 s, refused in milliseconds
since).
Under the generic composite label BouncyCastle made a signature check
per part of a certificate and compared the whole list of parts for each,
so the cost grew with the square of the parts: 18 to 47 s for a bag
entry of 20,000 parts in a 0.5 MB receipt that still verified, 2.9 s for
an x5c intermediate under the 256 KiB JWS cap. A certificate with that
label is now signed by nobody (owner Q144 a;
docs/evidence/2026-10-13-java-pretrust-reencoding.md).
A certificate labelled md2WithRSAEncryption made BouncyCastle run MD2
over its TBS once per issuer whose name matched, and every CA in the
bag was an issuer, copies of the root included: 2.5 to 2.8 s a call for
a cap-sized stranger beside seven root copies. Such a certificate is now
signed by nobody and a copy is not tried as an issuer again, 0.05 to
0.2 s; the core has no MD2, so both pass the stranger over (R20).
Signed attributes were DER-encoded, and so sorted, before the signature
was checked (2.8 to 4.9 s for one cap-sized nested attribute); Java now
hashes them as sent, 0.5 to 0.9 s. The core refuses the nested shapes at
its depth bound or value budget
(docs/evidence/2026-10-13-java-pretrust-shape.md).
BouncyCastle keeps a certificate's extensions and a SignerInfo's
attributes in a `java.util.Hashtable` under an unkeyed hash of each OID,
so many distinct OIDs of one hash would make building the table
quadratic, read from the sources and not measured. Java counts both
before BouncyCastle parses them and passes over a certificate with more
than 1,000 extensions, or leaves out a SignerInfo with more than 1,000
attributes, which bounds each table at about a million comparisons
(each insert scans the bucket twice), estimated from the sources. Each
comparison runs over up to 4,096 octets (10^6 of them at 4,000 octets
measured about 0.1 s), so a table at the cap costs roughly 85 to 170 ms and a receipt
0.2 to 0.4 s at worst; Apple's
certificates carry three to eight extensions and Apple's SignerInfo none
(docs/evidence/2026-10-13-java-oid-tables.md).

*Proof.* Trailing bytes: `receipt/reject-one-trailing-byte-after-the-der`;
in Rust `CmsError::Trailing` (`rust/openssl/src/cms.rs`, from the header
walk) with `rust/tests/receipt_negative.rs`
(`trailing_bytes_after_the_cms_blob_are_rejected`).
Amplification, size bounds and certificate flooding:
`rust/tests/envelope_bounds.rs` (a full-decode counter proves the flood,
behind a trailing byte or a broken envelope too, never reaches
`d2i_CMS_ContentInfo`), `rust/tests/hostile.rs`,
`rust/tests/input_size_caps.rs`,
`rust/tests/unauthenticated_key_cost.rs`, and in Java
`java/src/test/.../HostileReceiptInputTest.java`. JSON depth, Java's
bound (the core reads the input; DECISIONS.md R20, R40):
`java/src/test/.../InputSizeBoundsTest.java`. ASN.1 depth,
the core's bound of 32, which the shared vectors leave port-defined
(Java, whose nesting bound is BouncyCastle's, 64 by default, verifies
them; DECISIONS.md R20):
`receipt/unreadable-signed-content-nested-33-deep`,
`receipt/reject-an-envelope-nested-33-deep`,
`receipt/reject-an-envelope-nested-33-deep-in-context-tags`,
`receipt/reject-digest-algorithm-parameters-nested-33-deep`,
`receipt/reject-a-crls-entry-nested-33-deep`,
`receipt/reject-an-embedded-certificate-with-parameters-nested-33-deep`
and `receipt/unreadable-signed-content-nested-33-deep-in-context-tags`;
in Java, BouncyCastle's bound is reached and mapped, not thrown, by
`ReceiptDecoderTest` (100 deep). Constructed strings, a bound
of the core's decoder that the shared vectors leave
port-defined (Java, whose nesting bound counts chunk levels, verifies
them; DECISIONS.md R20):
`receipt/reject-econtent-rechunked-into-7-constructed-levels` and
`receipt/unreadable-attribute-value-rechunked-into-7-constructed-levels`.
Malformed structure, as shared
vectors: `receipt/reject-attribute-type-above-int32-max`,
`receipt/reject-attribute-type-that-truncates-to-a-modelled-type`,
`transaction/reject-x5c-leaf-that-is-not-a-certificate`,
`transaction/reject-x5c-root-that-is-not-a-certificate`,
`transaction/reject-apple-official-missing-x5c`. Defective certificates, on
both paths: `transaction/reject-x5c-certificate-version-11`,
`transaction/reject-x5c-duplicate-extension`,
`transaction/reject-x5c-corrupt-extension`,
`transaction/reject-x5c-unimplemented-curve`, and their receipt twins
`receipt/reject-signer-certificate-version-11`,
`receipt/reject-signer-carrying-one-extension-twice`,
`receipt/reject-signer-with-a-corrupt-extension`,
`receipt/reject-signer-on-an-unimplemented-curve`.

*Fuzzing.* [`rust/fuzz/README.md`](./rust/fuzz/README.md) lists six
targets: five over the core's operations, the receipt path and the C ABI,
and one over the module's canonical ABI in Wasmtime. The nightly
`rust-fuzz-openssl` job runs them over an OpenSSL built with
AddressSanitizer and coverage instrumentation, so the fuzzer follows edges
inside OpenSSL's own CMS, X.509 and ASN.1 code. [`java/fuzz/README.md`](./java/fuzz/README.md)
fuzzes the Java implementation with Jazzer. Each core target that can
accept an input carries an anchor-set invariant as well as "no crash": an
input the fuzzer gets accepted must fail against an unrelated anchor set.
Without that, an input that verifies says nothing about why. The wrappers'
fuzz jobs drive their public API through the module and check the
wrapper's own boundary.

### 3.8 Base64 malleability at the endpoint

The string a client sends is not the receipt, and two decoders that disagree
about what a string means are two verdicts. The rule is the one Apple's
verifyReceipt applies, measured on 2026-09-23 against production and sandbox
with genuine receipts
([`docs/evidence/2026-09-23-verifyreceipt-base64.md`](./docs/evidence/2026-09-23-verifyreceipt-base64.md)):
`receipt-data` is accepted only as non-empty standard base64 (`[A-Za-z0-9+/]`)
carrying exactly the canonical `=` padding for its length, with nothing else in
the string. Whitespace anywhere (a trailing line feed, line breaks at 64 or 76
columns, a leading space), the base64url alphabet, omitted, partial or extra
padding, anything after the padding and the empty string are all
`MALFORMED`, which is 21002 at the endpoint. The one freedom left
is the unused low bits of the last data character, which Apple accepts, so
both implementations accept them too. The core decodes with the `base64`
crate behind a shape check, Java with the JDK's decoder behind one; no
wrapper decodes base64 at all.

The rule this replaced accepted everything Foundation's
`base64EncodedString(options:)` can emit. It was reasoned from Apple's
documentation and never measured, and Apple refuses base64url, omitted padding
and line breaks alike.

An `x5c` entry follows the same rule and fails as `INVALID_CERTIFICATE`.

*Proof:* the nineteen `receipt-base64/*` cases, three accepting and sixteen
rejecting, plus `endpoint/receipt-data-urlsafe-padded`,
`endpoint/receipt-data-junk-after-padding`, `endpoint/receipt-data-empty` and
`endpoint/receipt-data-noncanonical-trailing-bits`; the 33 `decodeBase64`
groups; for `x5c`,
`transaction/reject-x5c-leaf-with-junk-character`,
`transaction/reject-x5c-leaf-in-base64url-alphabet`,
`transaction/reject-x5c-leaf-with-line-breaks`,
`transaction/reject-x5c-leaf-without-padding` and
`transaction/reject-x5c-leaf-with-extra-padding`.

### 3.9 Two implementations, one contract, and roots do not move

Goal 6 of §2 needs two verifiers that disagree. In 0.8.0 there are two
implementations, the Rust core and the Java implementation, and every
other package runs the core's one module, so a wrapper cannot disagree
with the core about a verdict. Both implementations answer the whole of
`fixtures/cases.json` on every change. Every fixture's SHA-256 is re-hashed
before any case runs, so a quietly edited fixture fails loudly everywhere.
`node tools/lint-cases.mjs` validates the file against
`fixtures/cases.schema.json`, and the `conformance` job in
[`.github/workflows/ci.yml`](./.github/workflows/ci.yml) runs the same
check. The nightly `java-differential` job runs both implementations over
every input it collects; every difference kept on purpose is recorded with
its reason in docs/rust-core/DECISIONS.md R20, and one that changes an
Apple-signed input's verdict, or accepts something unsigned, is a bug.

Anchors themselves ship pinned with each release and are never fetched, since
a runtime download would convert pinned trust into trust-the-network
(PLAN.md D12). The scheduled
[`apple-root-watch`](./.github/workflows/apple-root-watch.yml) workflow diffs
Apple's published certificates weekly and fails on change, and
[`apple-revocation-watch`](./.github/workflows/apple-revocation-watch.yml)
does the same for Apple's revocation lists against the built-in one
(§3.10).

### 3.10 Revocation: a built-in list, `distrust`, and Apple's lists

Since 0.14.0 a certificate on the verified path that Apple has revoked
fails as `CERTIFICATE_REVOKED` (21003 at the endpoint). The contract is
[docs/design/revocation.md](./docs/design/revocation.md); the decision
is docs/rust-core/DECISIONS.md R47; what Apple publishes is in
[the revocation survey](./docs/evidence/2026-11-05-apple-revocation-survey.md).
Three layers, all offline and all inside the core and Java:

- **The built-in list**, `certs/revocations.json`, compiled in and pinned
  like the roots. It cannot be replaced or turned off. It is append-only:
  an entry stays when Apple drops it from a later list.
- **`distrust`**: revocation keys (issuer id and serial) the caller adds
  in `Config`.
- **Apple's lists**, which the host downloads from the URLs the verifier
  reports (`revocationUrls`) and passes in `Config` as `revocationLists`.
  The library opens no socket: a host refreshes by building a new
  verifier.

The check runs after the path, the markers and the signature, and before
the payload is read, so a payload signed with a revoked key cannot steer
the verdict to `UNREADABLE_PAYLOAD`. It covers every certificate on the
path except the anchor; a root is removed with `roots`. It ignores dates:
whoever holds a leaked key chooses the payload's date, so a listed serial
is revoked whatever its `revocationDate`. A `certificateHold` entry
counts only while its list is fresh at the clock, and a `removeFromCRL`
entry never does. Neither does an entry whose reason is
`affiliationChanged`, `superseded` or `cessationOfOperation`: it says the
certificate went out of use, not that its key leaked, and revoking on it
would refuse every genuine payload the certificate ever signed. If Apple
lists a leaked key under one of those three reasons, or relabels one so
before a release has built it in, this check misses it and only
`distrust` catches it. The daily watch reports each such entry once.

A list is authenticated by its signature, never by its transport. Only a
configured root, a built-in WWDR issuer or an added issuer that chains to
a configured root can sign one, and an issuer is a name and a key
together, so Apple's retired "Apple Root Certificate Authority", which
shares Apple Root CA's key, cannot speak for it. A list that no such
issuer signed, or that is older than the newest list the built-in file
records for its issuer, is refused when the verifier is built. A forged
list therefore cannot unrevoke anything, and an old list cannot undo a
revocation the built-in list already carries. A list's bytes are parsed
before its signature is checked, so they are bounded first: at most 16
lists of 1 MiB each and 100,000 entries in all.

*What it does not do.* These limits are stated in the contract (§11) and
hold for every package:

- **The built-in list starts empty for APRV's chains.** On 2026-12-18 it
  holds nineteen entries, all on WWDR G6's list; Apple revoked the latest
  of them on 2026-11-23. The one entry on Apple Root CA's list is
  `cessationOfOperation`, which revokes nothing, so it is not in the
  file. None is a certificate APRV has seen on a genuine chain: neither
  the JWS signing leaf nor any receipt signer in `fixtures/` is listed. A list carries only serials,
  so what the nineteen WWDR G6 certificates were is not known here; they
  are keyCompromise entries from 2026. It protects against what Apple
  revokes next, not against anything known to sign App Store data today.
- **It moves at the speed of releases.** A revocation reaches a consumer
  through the daily `apple-revocation-watch` workflow, a pull request, a
  release and the consumer's upgrade. Apple's CDN caches each list for an
  hour, so even a host that refreshes its lists sees a revocation about a
  day after Apple lists it, at the earliest.
- **`distrust` presumes knowledge.** It helps only a consumer who learns
  of a revocation, with its issuer id and serial, before a release ships
  it.
- **Legacy receipts under WWDR G1 have no list.** The core still accepts
  receipts dated before 2023-02-07 whose signer the original WWDR
  intermediate (G1) issued. G1's list exists, but at 2.3 MB it is
  refused when the verifier is built (and its critical
  IssuingDistributionPoint would put it outside the profile anyway), and
  the built-in list does not import it. Apple Root CA's list still covers
  G1 itself, but a G1 receipt signer that Apple revoked is refused only
  through `distrust`.
- **A missing or stale list passes** (the owner chose no outage when
  Apple's CDN fails). So a network attacker who withholds the lists, or
  keeps feeding an old list that is still newer than the built-in
  `newest`, reduces the live layer to the built-in list and `distrust`
  without any call failing. Apple serves `crl.apple.com` over HTTP only
  today (HTTPS answers 404), so the transport gives no protection.
- **Monitoring is the caller's job.** `revocationValidUntil` is the
  earliest `nextUpdate` of the lists in force, null when an expected
  issuer has no list (or, under the caller's own roots with no added
  issuer, when there is none to expect), and a date in the past when one
  is stale. A host
  that relies on the live layer alerts on null or on a past date; no
  verifier fails a call for it.

*Proof.* Leaf and intermediate revoked through a list, through
`distrust` and through both: `revocation/jws-leaf-revoked-by-a-list`,
`revocation/receipt-leaf-revoked-by-distrust`,
`revocation/jws-intermediate-revoked-by-the-root-list` and their
siblings; a genuine Apple chain revoked by `distrust`:
`revocation/genuine-apple-signer-revoked-by-distrust` and
`revocation/genuine-apple-intermediate-revoked-by-distrust`. Dates
ignored and freshness: `revocation/stale-list-still-revokes`,
`revocation/stale-list-passes-an-unlisted-chain`,
`revocation/missing-list-passes`,
`revocation/certificate-hold-on-a-stale-list-does-not-revoke`. Reasons:
`revocation/superseded-does-not-revoke`,
`revocation/superseded-intermediate-verifies`,
`revocation/superseded-leaf-in-distrust-is-revoked`,
`revocation/unknown-reason-revokes` and their siblings. The check's
place: `revocation/revoked-leaf-signing-an-unreadable-payload`
and `revocation/two-signers-first-revoked-second-genuine`. Lists that
cannot speak: `revocation/refuse-list-bad-signature`,
`revocation/refuse-list-unknown-issuer`,
`revocation/refuse-list-same-key-other-name`,
`revocation/refuse-apple-retired-root-name-list`, and Apple's real stale
root list, `revocation/refuse-apple-stale-root-list`. Formats ignored, not
refused: `revocation/ignored-list-*`. The bounds and the built-in list
are unit tests in each implementation (`rust/tests/revocation.rs`,
`java/src/test/.../RevocationTest.java`), and `RevocationTest` pins
Java's copy of the built-in list to `certs/revocations.json` byte for
byte.

## 4. Non-goals

Not defended against here, by decision rather than omission.

- **Replay and entitlement bookkeeping.** A valid signature proves a payload
  came from Apple, not that the presenter is entitled to it. Tracking
  transaction ids is the caller's job (PLAN.md D4, INTENT.md).
- **Refund, revocation and subscription state.** These need Apple's App Store
  Server API or Server Notifications V2. The library has no entitlement
  helper: the signed claims say only what was true at signing, and a billing
  grace period or `isUpgraded` is not in the transaction at all (PLAN.md
  D5).
- **Payload freshness.** No verifier rejects a payload for its age. How old a
  genuine payload may be is the caller's decision, made on its `signedDate`
  or the receipt creation date.
- **Online revocation checks.** No OCSP, and no library downloads a
  revocation list: the host does (§3.10). Offline verification is the
  point, and Apple's own libraries check revocation only with OCSP, online,
  with the validity date moved to now.

  What that leaves open is in §3.10: a key Apple revokes is refused only
  once a release carries it, a host passes a list that names it, or the
  caller adds it to `distrust`. Until one of those happens, a payload
  back-dated into the leaked certificate's validity window verifies in
  both implementations, as before 0.14.0.
- **Observability.** No logging, metrics or callbacks: machine-readable reason
  codes and nothing else, with alert policy left to the integrator
  (PLAN.md D11).
- **Client-side validation, and any call to an Apple endpoint** (INTENT.md).
- **A malicious integrator**: caller-supplied anchors and clocks are trusted,
  and so is anyone who can write where the package is installed.
- **Protecting the verdict with isolation.** The sandbox around the module
  protects the caller's process, never the answer (§6).

## 5. Residual risks in the algorithm

- **No parser differential is open.** Both of the ones this section used to
  list are pinned. Resource bounds: the contract states a floor of 1 MiB and
  20,000 ASN.1 nodes, and `receipt-byte-floor` and `receipt-node-floor` hold
  it from within 2% each. `x5c[2]`: every implementation parses all three
  entries, none trusts the third, and
  `transaction/reject-x5c-root-that-is-not-a-certificate` holds it. The
  certificate checks pinned for `x5c` entries — an unknown X.509 version, a
  repeated extension, an extension value that stops decoding, a public key
  on a curve the implementation does not have — hold on the receipt path
  too: `receipt/reject-signer-*` pins all four as rejected before the
  signature is checked, the signer that does not decode as
  `INVALID_CERTIFICATE` or `MALFORMED` (implementations may choose between
  them, docs/design/0.7-api.md), and the key on an unimplemented curve as
  `INVALID_CERTIFICATE`. An embedded certificate that is not the signer is
  a defect of the receipt (`MALFORMED`), not of a certificate. A public key
  is decoded only once a pinned root vouches for its certificate, so a
  stranger whose only defect is its key is never read and the receipt is
  judged without it (`receipt/verify-with-a-stranger-whose-key-is-unreadable`);
  a receipt naming a signer it does not carry is told apart from a
  defective certificate by
  `receipt/reject-signer-absent-beside-a-malformed-stranger`.
- **Known differences between the core and Java are recorded, not
  closed.** OpenSSL decodes at most six levels of constructed string
  (`ASN1_MAX_STRING_NEST`), OpenSSL re-encodes signedAttrs (§3.3), and a
  few encodings deep in unsigned or payload values answer differently.
  docs/rust-core/DECISIONS.md R20 lists each with its reason; none changes
  the verdict of an Apple-signed input or accepts anything unsigned.
- **`jackson-core` in Java** is the one JSON dependency left: 0.7 dropped
  `jackson-databind` and `jackson-annotations`, and with them the databind
  CVE history a consumer's scanner used to surface (PLAN.md D16).
- **Java does not follow the host's security policy.** It parses
  certificates, builds and validates chains, and checks signatures and
  digests with its own pinned BouncyCastle instance, never through the JVM's
  provider list, so `jdk.certpath.disabledAlgorithms` and the JDK's other
  algorithm restrictions in `java.security` do not apply to it. That is
  deliberate: a policy that disables SHA-1 outright, as RHEL and Fedora
  crypto policies do, made the JDK's PKIX code refuse every genuine legacy
  receipt. The cost is that an administrator cannot restrict this library
  through that policy; what it accepts is set by the library and the
  caller's roots. BouncyCastle's own `org.bouncycastle.*` settings, which
  `java.security`, a thread-local override or a system property can carry,
  still reach it: none can make a forged signature verify, but they can
  refuse genuine input or admit an unusual encoding of signed content
  (java/README.md, "One platform caveat: BouncyCastle, not the JDK's
  PKIX", lists them). The Wasm packages are in the same position for a
  different reason: the module carries its own OpenSSL, so the host's
  OpenSSL configuration never reaches it.
- **SHA-1 is accepted for legacy receipts**, and the device-hash binding is
  SHA-1, because Apple signs them that way. Neither can be chosen differently
  and still verify genuine receipts.
- **MD5 is accepted too: there is no digest floor.** Both implementations
  take any certificate or CMS signature their crypto library verifies
  (docs/rust-core/DECISIONS.md R20, "Algorithm policy"), so an MD5 or
  SHA-1 signature in the chain or on the `SignerInfo` verifies like a
  SHA-2 one. No genuine Apple chain or receipt uses MD5. The risk is low because a collision forgery needs
  a pinned Apple CA, or a marker-carrying signer below one, to have
  signed content the attacker chose with that hash; the forged certificate
  or payload then reuses that signature. Refusing MD5, or SHA-1 where
  Apple does not use it, would be a behaviour change across the Rust
  core, Java and `fixtures/cases.json` together (AGENTS.md, "Behavior
  changes").

## 6. Where the core runs: isolation

A hostile receipt meets the Rust core in one of five settings. Each class
names what separates the core from the caller's process
(docs/rust-core/THREAT-MODEL.md §2):

| Class | Where the core runs | What bounds it | Packages |
|---|---|---|---|
| A | Wasm in the caller's process, interpreted | software bounds checks in the interpreter; no machine code generated | Swift (WasmKit) |
| B | Wasm in the caller's process, compiled to machine code | the runtime's compiled code, with its bounds checks, guard pages and signal handlers | Node and the JS runtimes, Go (wazero), Python (wasmtime-py), Ruby (the `wasmtime` gem), .NET (Wasmtime) |
| C | JVM bytecode compiled from the module, in the caller's JVM | the JVM's memory safety; no native code | Java `-wasm` on the Endive engine |
| D | a separate process, with class B inside it | the operating system's process boundary | Java `-wasm` on the server engine, PHP, any client of `aprv-server` |
| E | native code in the caller's process | nothing | not shipped by default: the Rust crate and the C ABI, for callers who choose them |

**What the module can reach.** `aprv.wasm` imports exactly one function,
`random-get`, which returns random bytes the module copies into its own
memory; OpenSSL uses them for ECDSA blinding. The link-time C file inside
the module answers the clock from the call's `now-ms` and traps on every
other system call wasi-libc would make: no file, directory, environment,
argument or exit function works. CI lists the module's imports and fails
on anything else, and every host refuses to instantiate a module that asks
for more. A parser bug that a hostile receipt reaches stays in the
instance's linear memory; to reach the caller's process it needs a second
bug, in the runtime (classes A and B), in the JVM (class C), or in
Wasmtime and then the server's user's rights (class D).

**What isolation does not protect: the verdict.** The core computes the
answer inside the sandbox. A core compromised by a hostile input could
return "verified" for a forged receipt. The defences for the verdict are
§3's: the shared cases, fuzzing into OpenSSL, the reviews, and the Java
implementation as a second opinion on every case and, nightly, on the
corpus.

**What a compromised instance keeps.** An instance that is attacked and
does not trap keeps its state, so a later call on the same instance runs
in the attacker's state. The in-process pools reuse instances, and so
does `aprv-server` by default (`--lifecycle pool`).
`aprv serve --lifecycle fresh` gives every request a new instance, which
removes that carry-over at the cost of an `init` per request. Every host
discards an instance that trapped.

**No wrapper decides anything.** A wrapper reads the clock, copies the
input in, reads the JSON answer back and maps it; it has no parser, no
crypto and no trust decision. The `one-implementation` CI job fails on a
crypto, X.509, ASN.1 or CMS API in any non-Java wrapper outside its tests,
allowing only a CSPRNG for `random-get` and a SHA-256 to check a module or
binary against its pin. A trap, a result pointer outside the module's
memory, or an answer that is not the wire shape is `INTERNAL_ERROR` for
that call, never a verdict, and the instance is discarded.

**Per host.** WasmKit stops the whole process, rather than throwing, on an
out-of-range access by the host, so the Swift wrapper checks every range
before it touches the module's memory; it asks for software bounds
checking so that it installs no process-wide signal handler in its
caller's process. Endive's compiler does no post-compilation verification;
it compiles only our module, at build time, and the corpus runs through
the built jar in CI byte for byte against native. The Java `-wasm`
artifact on Java 8 never loads native code into the JVM.

## 7. The module, the binaries and the supply chain

- **`aprv.wasm` is built once per release, by our release job, with no
  cache,** from our source, with rustc, wasi-sdk, wasm-tools, wit-bindgen
  and the OpenSSL tarball pinned by version and SHA-256, and paths remapped
  so a second build reproduces the hash. `tools/reproduce-wasm.sh` rebuilds
  a tag's module in a fresh clone and compares it; the release job runs it
  against its own artifact.
- **One hash everywhere.** The module's SHA-256 is published with the
  release, with SLSA build provenance and a CycloneDX SBOM that names the
  toolchain and OpenSSL. Every package checks its copy against a pinned
  SHA-256 before it runs it: Go and Swift commit the module, the other
  packages pack the file the release built, and no library reads an
  environment variable or a path that could make it load another module.
  Swift computes that hash with swift-crypto: CryptoKit on Apple
  platforms, and on Linux swift-crypto's vendored BoringSSL, compiled into
  the caller's binary. Only the bundled module's bytes reach it, never an
  input.
- **The WIT is the contract.** CI reads the interface back from the built
  module and diffs it against `rust/bindings/abi/wit/aprv.wit`. The export
  names carry the ABI version, so a wrapper built for one version finds no
  export in a module of another and fails at `Verifier` creation instead of
  misreading its arguments.
- **Precompiled code is trusted like a binary.** Wasmtime runs a
  precompiled module as machine code without validating it. `aprv-server`
  runs only the precompiled component embedded in the binary at build
  time, and its runtime-only build has no compiler to accept anything
  else. Python's compile cache is the one other place compiled code lives
  (§10).
- **Server binaries are pinned where they are fetched.** The Java server
  engine takes a binary from a classifier jar, our GitHub Release or a
  mirror the user names, and runs it only if its SHA-256 matches the pin in
  the jar (or the one the user gave): written to an owner-only cache
  directory as a temporary file, hashed while it streams, made executable
  and renamed only on a match, hashed again before every start. PHP's
  `aprv-install` checks the SHA-256 in `php/SHA256SUMS` and installs
  nothing on a mismatch; nothing downloads at request time.
- **Runtimes we do not build.** wasmtime-py, the `wasmtime` gem, Wasmtime
  .NET, wazero, WasmKit, jco and Endive are dependencies with a floor, and
  their fixes reach users through the users' own updates. Each is a large
  runtime the package did not carry in 0.7; we raise a floor when an
  advisory makes the old range unsafe. Runtimes have bugs: the security
  review of Wasmi, done while it was a Python candidate, is the example —
  one issue reported privately upstream on 2026-09-27; not reachable for
  aprv.wasm. Wasmi is not shipped.
- **Publishing** never uses a cache, attests every artifact, and the
  post-publish smoke installs from the real registries.

## 8. Resource limits

Every host inherits the core's input bounds (§3.7). A hostile 3 MiB
receipt of tiny attributes used to cost 145 MiB of process memory in Node;
since the header walk it is refused before the payload is read, and the
module's linear memory grows to about 16 MiB (docs/evidence/2026-09-29-core-review-fixes.md).
The signed-payload path reaches the full payload decode after the walk and
the signature, and has not been re-measured.

| Host | Memory | CPU and time |
|---|---|---|
| `aprv-server` | 256 MiB of linear memory and one instance per store; a larger grow traps; at most four request bodies per worker received or queued at once, each cut to the 3 MiB cap | 10 s of guest time per call by default (epoch interruption); a semaphore of one worker per CPU, held until the guest call ends; a body must arrive within 30 s of admission or gets 408; the 3 MiB body cap, answered with 413; at most 512 connections open by default (`--max-connections`); a connection is closed when it has sent no complete request head 30 s by default (`--header-timeout-ms`) after accept or after its last response, or when a response write has sent nothing for that long |
| Go, Python, Ruby, .NET | 256 MiB of linear memory per instance; an instance past it traps and is discarded (.NET also drops an instance that grew past 64 MiB) | no guest time limit |
| Swift | no per-instance limit in WasmKit's public API; an instance whose memory grew past 64 MiB is dropped | no guest time limit |
| Node | the engine's limit for a 32-bit memory; workerd's 128 MB isolate | the platform's own CPU limits |
| Endive (Java 11+) | none of its own: the module declares no maximum, so memory can grow to the JVM heap | no guest time limit |
| Java 8 server engine, PHP | as `aprv-server` | as `aprv-server`; PHP's CLI process ends with each call |

A looping input would hold an in-process worker until the call returns;
the core's bounds are what keep every call short (§3.7). Only
`aprv-server` enforces a guest time limit today.

## 9. `aprv-server`

- **Binding.** `127.0.0.1` unless `APRV_LISTEN` says otherwise, in and out
  of Docker. Inside the image the server listens on `127.0.0.1:8080`, so a
  published port reaches nothing until the operator sets
  `APRV_LISTEN=0.0.0.0:8080`, preferably published as
  `-p 127.0.0.1:8080:8080`.
- **Token.** With a token configured (`--token-file` or `APRV_TOKEN`), a
  `/v1/` request without the right `X-Aprv-Token` gets 401. A server bound
  beyond loopback should always have one, and `aprv serve` prints a
  warning on stderr when it binds beyond loopback without one. A
  `--token-file` that holds no token (empty or only whitespace) stops the
  server at start rather than turning the token off. The health, readiness
  and OpenAPI routes need no token.
- **No token beyond loopback is a warning, not a refusal.** The server is
  stateless and holds no secret: its roots are public certificates, and
  no route hands back anything from another caller's request. A client
  that reaches an open server can spend its CPU, bounded by the workers,
  the guest time limit and the bodies in flight (§8), and can get verdicts
  for inputs of its own. `X-Aprv-Now-Ms` is that call's clock (the
  validity instant when the input states no usable date, and
  `request_date` at the endpoint), so it changes only that caller's own
  verdict. A deployment that exposes the server should set `APRV_TOKEN`
  or `--token-file`.
- **Connections are bounded before the token is read.** The token is a
  header, so it protects nothing until a request head has arrived. A peer
  without it can still open connections; the server accepts at most
  `--max-connections` (512 by default) at once and closes any that has
  not sent a complete head within `--header-timeout-ms` (30 s by default)
  of accept or of its last response, or whose response write has sent
  nothing for that long. The head deadline restarts after every response,
  and any request gets one: `GET /healthz` needs no token, and a 401 is a
  response too. So a peer that sends a request before each deadline keeps
  its connection, and its place under the cap, without reconnecting, and
  enough such peers hold the server at its cap and leave new clients
  waiting in the listen backlog. The cap keeps the process within its
  descriptor limit (`ulimit -n`) only while that limit leaves room for
  the cap plus the listener, stdio and the other descriptors the process
  has open. Below that, accept fails with EMFILE, which the server reports
  on stderr and retries every second, and the cap is never reached; the
  server does not raise its own limit.
- **Plain HTTP.** The server speaks HTTP without TLS. It is meant for
  loopback, a sidecar or a private network; TLS termination belongs to the
  deployment.
- **Managed mode** (the Java 8 child): the child binds `127.0.0.1:0`
  whatever `APRV_LISTEN` says. The parent sends a fresh 256-bit token and
  the roots on the child's stdin, never in argv (world-readable under
  `/proc`) or the environment. The child exits on stdin EOF, so it ends with
  the JVM, even after `kill -9`. The parent refuses a server whose roots'
  fingerprints differ from its `Config`.
- **The image** is distroless, runs as a non-root user, has no shell, and
  its bases are pinned by digest.
- **The one-shot CLI** has no socket: stdin in, stdout out, exit codes 0,
  2, 3 and 70. PHP runs it through `symfony/process` from an argv array
  that holds no caller input; a shell (`/bin/sh` on 6.4, `cmd.exe` on
  Windows) may start it, with every argument quoted
  (docs/rust-core/THREAT-MODEL.md §9).
- **Errors that are not results** (401, a trap, an ABI fault) are RFC
  9457 problem documents; a verification result is always the module's
  JSON, with HTTP 200, or 413 when the body was over the cap and the
  module refused it for its size, so a client cannot mistake a server
  failure for a verdict.

## 10. Java artifacts and Python's cache

- **Two Java artifacts, one class name each.** The main artifact is the
  independent implementation; `-wasm` runs the module. They expose the same
  class names. The `-wasm` artifact's `Verifier.create` fails fast when it
  finds the main artifact's classes beside it, and the Gradle metadata
  declares a capability conflict. The main artifact does not look, so a
  Maven build that declares both and loads the main classes first runs
  the main artifact; both verify against the same pinned roots.
- **No configuration from the environment.** The Java libraries read no
  system property and no environment variable of their own, so nothing
  outside the code can switch the engine or point it at another binary.
  `noexec` directories block an extracted binary; such hosts use `url()` or
  `executable()`, which extract nothing.
- **A miscompiling JIT is an availability risk, not a forgery risk.**
  OpenJ9 0.61.0's JIT can miscompile BouncyCastle's `DERSet.encode` after
  warm-up. From then on the main artifact refuses genuine receipts in that
  process, and `Verifier.create` throws, while still accepting nothing
  unsigned. OpenJ9 is out of the CI vendor matrix and the library is not
  tested on it; a host that runs it anyway passes
  `-Xjit:exclude={org/bouncycastle/asn1/DERSet.*}` and keeps the
  known-good canary running (java/README.md, "Runtime notes: OpenJ9";
  docs/evidence/2026-10-13-openj9-derset-jit.md).
- **Python's compile cache holds native code.** wasmtime-py compiles the
  module at start and, with the cache on, stores the result on disk, where
  the next process runs it. Anyone who can write that directory can plant
  code. The cache lives in the user's own cache directory (the one
  platformdirs names), created private; it is off, silently, when there is
  no home directory, or when the directory is read-only, not owned by the
  running user, writable by group or others, or under a parent someone else
  could swap; `APRV_WASM_CACHE_DIR` moves it and an empty value turns it
  off (python/README.md, "The compile cache").

## 11. What the reviews found

Before 0.8.0 five adversarial reviews, by agents that did not write the
code, read every line of the OpenSSL adapter, the core's policy layer, the
fixes of the first round and the ABI crate, and tried to break each with
crafted input. The full record, finding by finding, is
[docs/rust-core/REVIEW-LOG.md](./docs/rust-core/REVIEW-LOG.md).

- Three rounds reported 61 findings: 2 blocking, 23 to fix before merge,
  36 notes. Nothing in memory safety, isolation or trust broke in any
  round: no
  double free, no per-call leak, no panic path, valgrind clean, no input
  verified without a valid signature under a pinned root, and none could
  move the instant at which the chain is judged.
- What broke in the first round was the set of cheap checks before the
  full CMS decode, which covered less than the 0.7 reader had. The fix is
  the header walk of §3.7, with 0.7's depth, value, certificate,
  SignerInfo and CRL bounds, run before OpenSSL decodes anything. The
  second round found the first fix incomplete in three places (a decode
  still ran before the walk, anchor order still decided two custom-root
  cases, the walk checked fewer primitive rules than OpenSSL) and, in the
  ABI crate, an unpinned compiler in the release build, over-cap inputs
  copied whole into the module's memory, and a C ABI that read C strings.
  All are fixed; the input cap is applied in every wrapper. The third
  round read the second round's own fixes and found two more gaps, both
  failing closed: with custom anchors, a same-named decoy certificate
  placed first in the unsigned bag still refused a genuine receipt (the
  bag is now filtered by signature link before the per-anchor runs;
  Apple's roots carry key identifiers and were never affected), and the
  walk refused chunked strings that OpenSSL joins (it now joins them
  too). It also added the guest-side range guard, tighter wire schemas
  and tests for the compiler pin.
- 51 shared cases came from the three rounds, and ten rows of R20's
  divergence table record the differences from Java they exposed.
- **Still open.** The third round's own fixes have had no reader but
  their author (REVIEW-LOG.md §11.9 says what closes the gate). No review
  ran the interpreter hosts' timings, and no fuzz campaign has run since
  the fixes.

## 12. Residual risks of the 0.8 architecture

- **Monoculture.** A bug in the core or in OpenSSL reaches every Wasm
  package at once. The Java implementation is the second opinion, not a
  fallback: a caller runs one or the other.
- **Isolation does not protect the verdict** (§6).
- **Endive is young** (1.0 on 2026-06-26, 1.1.0 on 2026-09-03) and does no
  post-compilation verification; JDK 17 and earlier run with its
  workaround for a C2 miscompilation. The corpus run through the built jar
  is the guard.
- **No guest time limit** in the in-process hosts (§8).
- **Python's cache** is native code on disk (§10).
- **Downloaded server binaries** move trust to our release process; the
  pin inside the jar or `php/SHA256SUMS` is what makes a replaced GitHub
  asset fail.
- **The C ABI and the Rust crate run the core natively** in the caller's
  process (class E). The C ABI also moves memory discipline to the caller:
  a handle freed twice, or freed while another thread is inside a call on
  it, is undefined behaviour, and a string the ABI returned that is
  released with `free()` rather than `aprv_string_free()` corrupts the
  allocator. What is closed from inside: a null argument is a status code
  and never a dereference, the `_bytes` calls take a pointer and a length
  so an embedded NUL cannot truncate an input (the older C-string calls
  read up to the first NUL), no input pointer is retained past the call, and every exported function runs inside `catch_unwind`. No
  verification logic lives in the ABI.
- **Java 8 security depends on the consumer's JVM vendor.** Oracle's public
  updates have ended; Corretto, Temurin and others still ship theirs. The
  Java 8 CI legs run on Corretto.
