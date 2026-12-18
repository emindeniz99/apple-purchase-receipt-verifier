# Security Policy

This library verifies Apple purchase receipts **locally** — its entire job is
security-sensitive parsing of attacker-suppliable input (PKCS#7 blobs, JWS
tokens). Bugs that make it accept a receipt it should reject are the highest
class of issue here.

[THREAT-MODEL.md](./THREAT-MODEL.md) is the full account: assets, attacker
goals, each mitigation with the test that proves it, the explicit non-goals,
and the residual risks.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting:
<https://github.com/emindeniz99/apple-purchase-receipt-verifier/security/advisories/new>

Please do not open a public issue for anything exploitable. You can expect an
initial response within a week.

## Supported versions

Only the latest release is supported. Every artifact in a release — npm,
PyPI, Maven Central, SwiftPM, the Go module, the `aprv-server` binaries and
image, and the registries listed in `BOOTSTRAP.md` as they come online — is
built from the same tag, so a fix ships to all of them at once. Every
package but the Java main artifact runs the same `aprv.wasm`, built once
per release: a fix in the Rust core, or an OpenSSL advisory that reaches
it, is one rebuilt module and one release. The Java implementation is
fixed in its own code in the same release.

## Dependency policy

A package's runtime dependency is, at most, the WebAssembly runtime that
runs the module (wasmtime-py, the `wasmtime` gem, Wasmtime .NET, wazero,
WasmKit; PORTS.md). Swift has one more, swift-crypto, for the SHA-256 that
checks the bundled module against its pin (CryptoKit on Apple platforms);
no input reaches it. Python has one more, platformdirs, pure Python with no
dependencies of its own, which names the compile cache's default directory;
the checks on that directory stay the package's own (THREAT-MODEL.md §10).
The Java main artifact keeps BouncyCastle and `jackson-core`, the `-wasm`
artifact Endive's runtime and `jackson-core`, and PHP `psr/clock` and
`symfony/process` (which starts the `aprv` binary; its floors, 6.4.33,
7.4.5 and 8.0.5, are the first of each line outside CVE-2026-24739); npm
has none. What goes into the module is pinned at build time: the Rust
compiler by `rust/rust-toolchain.toml`, and wasi-sdk, wasm-tools,
wit-bindgen and the OpenSSL tarball by version and SHA-256 in
`tools/wasm-toolchain.sh`. The rest of the surface is the test and release
toolchain. Four rules:

- **Seven-day cooldown.** Every ecosystem in `.github/dependabot.yml` waits
  seven days after a release before proposing it. Manual bumps follow the
  same rule (CONTRIBUTING.md, "Adding or bumping a dependency by hand").
  A release that fixes a security advisory waits 12 hours instead (owner,
  2026-12-02): a week is long to leave a published fix out, and half a
  day still covers a release pulled within hours. Dependabot's security
  updates never waited for the cooldown.
- **No install scripts in CI.** Every `npm ci` in the workflows runs with
  `--ignore-scripts`, and every `composer install` with `--no-scripts`.
- **Lockfile-strict installs in CI.** Every ecosystem with a lockfile commits
  it and installs from it under a flag that fails rather than re-resolves, so
  a hijacked release cannot reach a runner before the cooldown has looked at
  it: `npm ci`, `cargo --locked`, `uv sync --locked`, `composer install`,
  `BUNDLE_FROZEN=true`, `RestoreLockedMode` for NuGet, `swift
  --force-resolved-versions`, and Go's default `-mod=readonly` against
  `go.sum`. A few legs resolve from ranges on purpose, because resolving
  is what they test, and none of them can take a release younger than the
  cooldown: `php-lowest` (`composer update --prefer-lowest`) and Java,
  which pins exact versions and has no lockfile format.
  `php-symfony-process-8` moves one PHP package, symfony/process, to two
  exact versions on PHP 8.4, the 8.0.5 floor and a newest 8.x pinned in
  the workflow and bumped by hand, and keeps every other locked version.
  `swift-crypto-floor` moves one Swift pin, swift-crypto, to the
  manifest's 3.0.0 floor, and fails unless the pin records the commit
  that tag named when the leg was written.
- **No long-lived registry tokens.** npm, PyPI, RubyGems, crates.io and NuGet
  publish through OIDC trusted publishing from `release.yml`; there is no
  token to steal from a laptop or a workflow. Maven Central has no OIDC
  path, so its credentials live on the `maven-central` GitHub environment,
  reachable from that one job only.

Every workflow pins actions to a commit SHA and gives `GITHUB_TOKEN`
`contents: read` or nothing at the top; a job that writes asks for that
permission in its own `permissions:` block. `zizmor` checks the pins, the
permissions and the checkouts on every push. The jobs that write:

- `release.yml`: `id-token: write` for OIDC publishing and build
  provenance, with `attestations: write` where it attests;
  `contents: write` for the release assets and the `go/vX.Y.Z` tag;
  `packages: write` for the GHCR image; `actions: write` to dispatch the
  post-publish smoke run.
- `release-please.yml`: `contents`, `pull-requests` and `actions: write`
  to maintain the release PR, push to the release branch and dispatch
  `release.yml`, and `contents: write` in the job that commits the
  refreshed module copies and pins. Those two jobs push, so their
  release-branch checkouts keep the token (`persist-credentials: true`);
  every other checkout sets `persist-credentials: false`.
- `corpus-calls.yml`: `contents: write` to publish the corpus calls as a
  prerelease (run by hand, from `main` only).
- `nightly.yml`, `toolchain-watch.yml` and `apple-pki-watch.yml`:
  `issues: write` to open or comment on their report issue.
- `codeql.yml` and `scorecard.yml`: `security-events: write` to upload
  results, and for Scorecard `id-token: write` to publish them.

## What counts

Especially interesting:

- Signature or certificate-chain validation bypasses (forged receipt accepted)
- Trust-anchor confusion (accepting chains not rooted in the pinned Apple roots
  in `certs/`)
- Revocation bypasses: a certificate on the built-in list, on a revocation
  list the caller passed, or in `distrust` that still verifies, or a list
  no accepted issuer signed that changes a verdict
  ([docs/design/revocation.md](./docs/design/revocation.md))
- Differentials between the Rust core and the Java implementation, or a
  package answering differently from the module it runs — if two disagree
  on the same receipt, one of them is wrong
- ASN.1/JWS parsing crashes or unbounded work on malformed input (DoS in a
  server context), including a trap or runaway memory inside `aprv.wasm`
- Anything a hostile input reaches outside the module's sandbox, or a way
  to make a package run a module or an `aprv-server` binary other than the
  pinned one
- An `aprv-server` that answers without its token, or binds beyond
  loopback without being told to

A crash a fuzzer finds is reported privately too, and CI opens no public
issue. Every fuzz job, the nightly one and the eight that run on each
push, prints only the target and the SHA-256 of the crashing input; it
seals the input and the fuzzer's report with age to the maintainer's key,
keeps the sealed file as a run artifact for 30 days, and notifies the
maintainer through Telegram. Without the key it uploads nothing.
