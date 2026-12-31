# How CI is wired after the rust-core migration

What each workflow builds, what every job consumes, which jobs are gated
and on what, and which are held and why. The lanes' own `CI-NOTES.md`
files say what their jobs run; this file says how the jobs connect. The
decisions cited (OD-01 to OD-14) are in `docs/rust-core/STATUS.md`.

## The module and the server binary

No host package commits `aprv.wasm` (Go and Swift will, once, at
integration: DECISIONS.md R14), so every job that runs it gets it from
the same run.

- `rust-wasm` builds `aprv.wasm`, `aprv.component.wasm`, `aprv.wit` and
  `SHA256SUMS` with `rust/bindings/abi/build.sh`, the toolchain
  `tools/wasm-toolchain.sh` pins, and the rustc of
  `rust/rust-toolchain.toml` (named in `RUSTUP_TOOLCHAIN`, because
  `build.sh` runs from the repository root, where rustup does not read
  that file). It uploads them as the `aprv-wasm` artifact and does
  nothing else, so host jobs start as soon as it finishes. Those build
  steps live in the composite action `.github/actions/build-module`,
  which nightly.yml's `corpus-reference` uses too; the caller restores the
  toolchain cache before it.
- It runs whenever any area is selected (`changes` output `module`).
  Every host job receives the module this run built, never one from an
  earlier run (OD-01).
- `.github/scripts/place-module.sh <artifact-dir> <host>...` checks the
  artifact against its `SHA256SUMS`, copies the module where the host
  reads it (Node takes the component), and rewrites that host's tracked
  pin in the checkout. A pin that differs from the build is a
  `::warning::`, not an error: pins lag the core between releases, and
  `release-please.yml` rewrites them on the release branch.
- The ci.yml host jobs take both steps from one composite action,
  `uses: ./.github/actions/place-module` with `host:`, after their
  checkout: it downloads `aprv-wasm` to `$RUNNER_TEMP/aprv` and runs
  `place-module.sh` for that host. The two java-wasm jobs that also need
  the server binary still download and place in their own steps. The call
  is the `./` path form on purpose: GitHub's `$/` self-repository form
  loads the action from the repository archive, which `.gitattributes`
  (`* export-ignore`, the PHP package allowlist) leaves without `.github/`,
  so every job failed at "Set up job" with "Can't find action.yml" (#245,
  run 37184611615). zizmor's `self-repository` audit, which asks for `$/`,
  is disabled in `.github/zizmor.yml` for that reason.
- `aprv-server-linux` builds the static x86_64 musl `aprv` around the
  run's component (`rust/server/scripts/build-static.sh`, which needs
  `musl-tools` for the C that Wasmtime compiles) and uploads it as
  `aprv-server-x86_64-unknown-linux-musl`. It runs when the server, PHP
  or Java is selected (`changes` output `server-bin`). PHP jobs get it as
  `APRV_BIN`; the java-wasm jobs as `-Daprv.server.linux-x86_64` with a
  `SHA256SUMS` generated beside it.

## ci.yml, by area

`changes` (`.github/scripts/changed-areas.sh`) selects the areas `java`
(including `java-wasm/`, `java-bench/`, `jvm-interop/`), `node`, `python`,
`ruby`, `php`, `go`, `rust`, `swift`, `dotnet` and `server`
(`rust/server/`). A change to the core, the bindings or the toolchain
selects every area. Each job below runs when its area is selected; the
second column is what it takes from other jobs.

`ci-ok`, the last job, needs every other job in `ci.yml` and runs with
`always()`: it fails when any of them failed or was cancelled and passes
when each passed or was skipped. **Branch protection should require
`ci-ok` alone**, not the individual checks, which come and go with the
area filter, the pull-request tier and every merge or rename of a job.
Its first step fails when a job in `ci.yml` is missing from its `needs:`.

| Area | Jobs | Consumes |
|---|---|---|
| module | `rust-wasm`; `rust-wasm-checks` (tools' tests, `check-wasm.sh`, on a PR `check-wit-version.sh` against the base (an interface change must move the WIT package version; doc comments may change freely), the ABI tests, the cases, the wire schemas, wasm32 clippy, a reproduction in a fresh clone); `rust-wasm-abi` (`rust/bindings/abi/tests` with `APRV_WASM` and `APRV_COMPONENT`); `wasm-copies` (every committed copy and every pin; strict on `release-please--*` branches, warnings elsewhere) | `aprv-wasm` |
| rust | `rust` (`--workspace`, target/ cached, 40 minutes, strace required, the 1.85.0 floor without `aprv-abi`, and a leg on an OpenSSL 4 built by `tools/openssl-native.sh`: OD-09), `rust-lint` (with `tools/check-layering.mjs`), `rust-ffi`, `elixir-ffi`, `rust-fuzz`, `rust-supply-chain` | nothing |
| server | `aprv-server` (x86_64 gnu, aarch64 musl with its own static build, macOS, Windows: fmt, both clippy feature sets, tests with `--include-ignored`), `aprv-server-contract` (Spectral, two Schemathesis runs), `aprv-server-image` (buildx from source per architecture, and the `prebuilt` stage on amd64, each through `docker-smoke.sh`) | `aprv-wasm`; `aprv-server-linux` for the contract and the prebuilt image |
| node | `node`, `node-runtimes` (node, bun, deno, workerd, edge), `node-browsers` (Playwright), `node-lint`, `smoke-npm` | `aprv-wasm` (the component) |
| python | `python` (Python 3.11 to 3.15 on the six runner images wasmtime-py ships wheels for, a second warm-cache run; on a pull request every line on Linux x86_64 and 3.11 and 3.15 on Linux arm64, with macOS and Windows in the wrapper jobs), `python-musl` (digest-pinned `ghcr.io/astral-sh/uv` Alpine images, with `libgcc`), `python-fuzz`, `python-tools`, `smoke-pypi` | `aprv-wasm` |
| go | `go`, `go-platforms`, `go-cross`, `go-checks` (`go-lint`, then `go-scratch`: a static corpus runner in an empty chroot), `go-race`, `go-fuzz`, `smoke-go` | `aprv-wasm` |
| swift | `swift` (6.3 and 6.4 containers, debug build then release tests), `swift-crypto-floor` (the same on 6.3 with swift-crypto moved to the manifest's 3.0.0 floor), `swift-macos` and `swift-ios` (`macos-26`: the package needs Swift tools 6.3; on a pull request both run in `swift-apple`, through `.github/scripts/swift-apple.sh`), `swift-fuzz`, `swift-format`, `smoke-swiftpm` | `aprv-wasm` |
| ruby | `ruby`, `ruby-gem`, `ruby-macos`, `ruby-tools`, `ruby-fuzz`, `smoke-rubygems` | `aprv-wasm` |
| dotnet | `dotnet`, `dotnet-checks` (`dotnet-format`, `dotnet-mono`, `dotnet-trim`, `smoke-nuget`), `dotnet-fuzz` | `aprv-wasm` |
| php | `php` (the suites, then the conformance cases, then HTTP on 8.4), `php-lowest`, `php-symfony-process-8` (PHP 8.4 with symfony/process moved alone to the 8.0.5 floor and to an exact, cooled-down newest 8.x; the lock pins 7.4), `php-checks` (`php-format`, then `php-static`), `php-fuzz` | `aprv-server-x86_64-unknown-linux-musl` |
| java | `java`, `java-vendors` (`java-vendors.yml`, a reusable workflow: every HotSpot vendor setup-java ships on 8, 21 and 25, Temurin on 8 only; a pull request runs temurin 8 and graalvm 25, a push to main the whole matrix under `continue-on-error`, so a vendor's download outage cannot hold release.yml's ci-passed gate, and nightly.yml the whole matrix again, blocking), `java-runtime-8`, `java-jackson-floor` (the suite with `jackson.version` at the 2.16.1 floor), `java-bouncycastle-floor` (the suite with `bouncycastle.version` at the 1.86 floor), `java-distroless`, `java-spring-boot`, `java-fuzz`, `java-checks` (`java-format`, `java-hardened-policy`, `jvm-interop`, and `smoke-maven`: the pure-Java 0.7 artifact, which needs no module) | nothing |
| macOS on pull requests | `macos-wrappers` (`macos-latest`) runs the macOS legs of `go-platforms`, `ruby-macos`, `dotnet`, `python` (3.11 and 3.15 only), `rust-ffi` and `aprv-server` in sequence in one job, each port's steps after the first under `!cancelled()` so one failure does not hide the rest; its `aprv-server` steps restore the same target cache key as `aprv-server`'s macOS leg. `swift-apple` (`macos-26`, which Swift's Xcode needs) runs `swift-macos`'s suite and then `swift-ios`'s build, the build under `!cancelled()`. A pull request that selects both therefore takes two macOS runners, `macos-wrappers` and `swift-apple`; a Swift-only one takes `swift-apple` alone, and one that selects neither takes none. It used to queue about 14 macOS jobs. A push to main runs every macOS leg in its own job, with `python` on both `macos-15` and `macos-15-intel` | `aprv-wasm` |
| Windows on pull requests | `windows-wrappers` (`windows-latest`) runs the Windows legs of `go-platforms`, `dotnet` and `python` (3.11 and 3.15; `windows-11-arm` sits out) in sequence, the same way. `rust-ffi` and `aprv-server` keep their own Windows legs: `rust-ffi`'s is the longest job of a full run (about 10 minutes) and `aprv-server`'s runs 5 to 8 minutes on a cold target cache, so folding either would lengthen the critical path. A push to main runs every Windows leg in its own job | `aprv-wasm` |
| shared suites | `.github/scripts/rust-ffi-suite.sh`, `aprv-server-suite.sh` and `python-suite.sh` hold the commands of `rust-ffi`, `aprv-server` and `python`, so the per-OS jobs and the two combined jobs run the same commands. The Linux-only steps (the 1.85.0 floor, the generated header, the aarch64 static binary) stay steps of their own job. Go, Ruby and .NET are one or two commands each and stay inline in both places; change them together | nothing |
| java | `java-wasm-endive` (JDK 11 to 27), `java-wasm-runtime-8` (the server engine on a real Java 8, with a noexec check), `java-wasm-consumers` (jvm-interop and Spring Boot on the -wasm artifact), `java-classpath-guard` (`java-wasm/scripts/classpath-guard.sh`) | `aprv-wasm`; the server binary for the first two |
| always | `one-implementation` (`--enforce all`, with the per-file allowlist OD-04 describes in `tools/check-one-implementation.mjs`), `conformance` (`tools/check-cert-copies.mjs`, which finds `rust/certs` alone since Phase 7, and `tools/check-licence-copies.mjs`), `zizmor` | nothing |
| images | `image-age`, on a pull request that changes a Dockerfile, a workflow or a composite action (`changes` sets `images` from `tools/image-age-check.mjs`'s pathspecs) | nothing |

`image-age` holds a new container image digest for the same seven days
Dependabot's cooldown waits. That cooldown can date only Docker Hub
images: for gcr.io (distroless in `rust/server/Dockerfile`) and every
other registry, Dependabot opens the PR at once with "Cooldown could not
be applied", and a digest moved by hand never had a cooldown.
`tools/image-age-check.mjs` reads the digest-pinned images at the PR's
base and merge commit and dates each digest the PR adds: gcr.io by the
digest's `timeUploadedMs`, Docker Hub by `tag_last_pushed` when the PR's
tag still names the digest, else by the earliest tag in the tags list that
names it. It never uses the image config's `created`, which distroless
sets to 1970. A digest under seven days old fails the job, and so
`ci-ok`, with the time it clears; re-run the failed jobs after that time.
ghcr.io gives no push time without a token, so a ghcr.io digest, or one
no registry dates, is a warning to check by hand. A registry that does not
answer fails the job too, as toolchain-watch does; a re-run settles it.
The job runs for every author: a digest a person moves obeys the same
rule.

`go-checks`, `java-checks`, `dotnet-checks` and `php-checks` each hold
what used to be two to four jobs of under a minute or two after about
30 s of setup, on the same runner and toolchain. Each former job is a
group of steps headed `# --- <old name> ---`, so a document that names
`go-lint` or `dotnet-trim` means that group. Every group after the
first runs under `!cancelled()`, so one check's failure does not hide
the others. Not merged: jobs on another runner or in a container,
matrices, jobs over about five minutes, and the pairs whose toolchains
differ on purpose (`node-lint` on Node 22 and `smoke-npm` on the Node 20
floor; `python-tools` on 3.13 and `smoke-pypi` on the 3.11 floor;
`ruby-tools` on 3.4 and `smoke-rubygems` on the 3.3 floor; `smoke-go` on
the Go 1.25 floor; `php-lowest` on PHP 8.2).

The eight fuzz jobs (`go-fuzz`, `rust-fuzz`, `dotnet-fuzz`, `php-fuzz`,
`ruby-fuzz`, `python-fuzz`, `swift-fuzz`, `java-fuzz`) build in a step of
their own, so a compile error stays readable, then fuzz with each
target's output in a file on the runner (`.github/scripts/fuzz-quiet.sh`
over the targets the harness's `run.sh list` names; `go-fuzz` writes the
same list inline). Each target fuzzes for 60 s on a push and 10 s on a
pull request (`FUZZ_SECONDS` on the fuzz step), so a pull request still
replays the committed seeds through every target without paying the
push's budget; `nightly.yml`'s `rust-fuzz-openssl` keeps its ten minutes
per target. On a failure, `.github/scripts/fuzz-report.sh`, the
only step that holds the Telegram secrets, hands each failed target to
`fuzz-finding.sh`, which prints the target and the input's SHA-256 and
seals the input and the log; the job uploads only
`fuzz-findings-sealed-<job>` and fails (R37). `swift-fuzz` installs curl
first, since the swift image ships without it.

## Gated and held

| Job | Gate | Why |
|---|---|---|
| ci.yml `smoke-crates`, release.yml `publish-crates`, post-publish-smoke.yml `crates` | `vars.APRV_PUBLISH_CRATES == 'true'` | OD-03: neither the crate nor `aprv-openssl`, which it needs, has ever been published to crates.io. openssl-sys no longer blocks it (0.9.119 builds OpenSSL 4); the owner decides when to set the variable (BOOTSTRAP.md) |
| release.yml `publish-maven`, the `-wasm` steps only | `vars.APRV_PUBLISH_JAVA_WASM == 'true'` | Owner, 2026-10-04: `apple-purchase-receipt-verifier-wasm` is a preview whose API may still change, and a version on Central is permanent (Central does not delete or replace a published release), so its first upload waits for the variable. The jar is built and tested in CI whenever Java or the core changes, and the main artifact deploys on every release regardless; a held release prints a notice. The owner flips the variable when the API is settled (BOOTSTRAP.md, "Maven Central") |
| nightly.yml `corpus-reference`, `corpus`, `corpus-verdicts` | `fixtures/corpus.json` names the calls archive; the archive must match its `sha256` | OD-05: the calls (250 MB) stay out of the repository. A missing or malformed pin file fails `corpus-reference`. It builds `aprv.wasm`, the component and `aprv.wit` from the commit with `.github/actions/build-module` (the steps of `ci.yml` `rust-wasm`), takes `calls/<corpus>.pinned.jsonl` from the archive and derives the module's own rows from them with the trap host, twice, identical (`tools/corpus.sh g1`). The G1 directory it uploads (`aprv.wasm`, `aprv.component.wasm`, `aprv.wit`, `SHA256SUMS`, `same.py`, `calls/`, `rows/`) is what each `corpus` leg runs its lane's corpus script over, rows only: the suites run in `ci.yml`. Because the rows come from the commit, a module or ABI change between releases does not turn the legs red (DECISIONS.md R35, 2026-11-02). `corpus-verdicts` compares those rows with the last release's module's (its assets, checked against its `SHA256SUMS`, run by its tag's trap host) and reports a flipped `verified` or `status` as a warning with counts, never a failure |
| release-please.yml `release-branch-corpus` | a release branch | `tools/corpus.sh` derives the rows of the module `release-branch-wasm` built and of the last release's module from the pinned calls; `tools/corpus-compare.py` fails the job if any row's `verified` or `status` differs and writes the identical, differing and flipped counts to the job summary. Read-only; it publishes nothing and commits nothing, and `refresh-wasm-copies` does not wait for it, so the module pins go in either way and a flip leaves the release-please run red |
| corpus-calls.yml | manual dispatch from `main` | Repacks the calls of the archive `fixtures/corpus.json` pins (checked against the pin first) into a calls-only archive, the same bytes for the same calls (`tools/corpus.sh pack`), named `corpus-calls-<sha256 prefix>`. A separate job with `contents: write`, no checkout and no cache publishes it as a prerelease (an existing one of that name is checked, never overwritten) and prints the new pin. Review that pin in a PR. No production receipt is an input |

No other job is gated on a file existing: every lane has landed, and a
gate that can only be true would turn a deleted directory into a green
run.

## Retired

| Job | Why |
|---|---|
| `node-runtimes-web` | `node/CI-NOTES.md`, its row: the `/web` entry point runs the same module as `.`, every `node-runtimes` leg smokes both entry points, and the `test:runtimes:web` script is gone |
| `node-runtimes-fastly` | `node/CI-NOTES.md`, its row (R5): Fastly Compute runs no WebAssembly; the `test:runtimes:fastly` script and `@fastly/js-compute` are gone |
| `node-fuzz` | `node/CI-NOTES.md`, its row, and the deleted `node/fuzz/`: it fuzzed the JavaScript DER, CMS and JWS readers, which are gone. The core's fuzz jobs cover the parser |
| `php-mutation` | `php/CI-NOTES.md`, "Jobs to delete or change": `MutationTest` mutated receipts through the PHP verifier, which is gone, so the `mutation` group no longer exists. The module's mutation corpus is lane A's |
| `node-roots-generated`, `go-generate-check`, `dotnet-roots`, and the root drift steps in `ruby` and `php-static` | Phase 7 (the "Phase 7" sections of `node/`, `go/`, `dotnet/`, `ruby/`, `php/` and `rust/bindings/` CI-NOTES): the wrappers' copies of the roots and their generators are deleted, since the three Apple roots live only in the module |

## release.yml

- `build-wasm` builds the module with the pinned toolchain and checks
  every committed copy and every pin strictly.
- `precompile-server` builds the Cranelift precompiler once on
  ubuntu-latest (`--features compile,wasmtime/all-arch`, LTO off and 16
  codegen units through Cargo's environment), writes build-wasm's
  component's `.ccwasm` and manifest for each of the six server targets,
  and publishes their SHA-256 lines as its `sums` output. The spike
  (`docs/evidence/2026-10-31-cross-build-spike.md`) measured these files
  byte-identical to the ones each native leg used to precompile for
  itself.
- `build-server` checks its target's `.ccwasm` and manifest against
  `sums` and builds `aprv-<target>[.exe]` around them with
  `build-static.sh --ccwasm` (stage 2 only; musl legs install
  `musl-tools`), which refuses a `.ccwasm` precompiled from any component
  but build-wasm's (`COMPONENT_SHA256`). The macOS legs check the minimum
  macOS each binary declares (`otool -l`: `LC_BUILD_VERSION` minos, or
  `LC_VERSION_MIN_MACOSX` below 10.14) against the matrix's `minos`,
  rustc's default deployment target, which `SUPPORT-MATRIX.md` states.
- `reproduce-server` rebuilds the two Linux builds in a fresh clone
  (`tools/reproduce-server.sh` with `-` for the expected hash) beside
  build-server: it needs build-wasm only, so the x86_64 leg no longer
  runs a build and a rebuild in a row. The clone builds its own
  precompiler. On x86_64 it rebuilds the component too; on aarch64 the
  script is handed build-wasm's component (`APRV_COMPONENT`), because
  `tools/wasm-toolchain.sh` pins x86_64 archives only. 0.8.0's first run
  (2026-10-04) failed on the arm leg for want of that.
  `server-reproduced` then requires each rebuilt `.ccwasm` to equal
  precompile-server's and each rebuilt binary to equal build-server's;
  `sbom` and `publish-maven`, and through them every job that ships a
  server binary, wait for it.
- The publish jobs never cache. `publish-pypi` builds with
  `tools/build_dist.py`. `publish-npm` requires the transpiled module and
  every licence file in the tarball (`node/scripts/check-pack.mjs` over
  `npm pack --json`; ci.yml's `smoke-npm` runs the same check, after the
  0.8.0 run found `prepack`'s build log on stdout ahead of the JSON).
  `publish-maven` hands both Linux binaries and their `SHA256SUMS` to the
  -wasm build. `publish-rubygems` copies the module into `lib/` and
  checks its pin.
- `tag-go-module` refuses to tag a tree without
  `go/internal/wasm/aprv.wasm` and its pin (the Go module is published by
  the tag alone, so the module must be committed first), and checks the
  proxy's zip carries the library and both files.
- `php-binaries` lays the binaries this release built out as
  `<tag>/<asset>` and runs `sha256sum -c --strict php/SHA256SUMS` there,
  after checking the file is not empty (OD-06). The `smoke` job then runs
  post-publish-smoke.yml for every published registry, `php` included.

### Completing or rehearsing a release from a branch

The tag's commit cannot be changed, so a release whose run failed part
way is completed from main: fix, merge, then

```sh
gh workflow run release.yml --ref main -f tag=vX.Y.Z
```

`ci-passed` refuses a `tag` that is not `v` + `version.txt` at the
dispatched commit or that release-please has not created; a branch
dispatch with neither `tag` nor `dry_run` is refused too (it would tag
`go/<branch>` and push an image named `<branch>`), as is a dispatch on a
tag that is not `vX.Y.Z`. The publish jobs skip every registry that
already carries the version and publish the rest; the tag-keyed jobs
(`release-assets`, `publish-image`, `tag-go-module`, `php-binaries`,
`smoke`) take the tag from the input. A completion publishes the tree at
the dispatched commit, not the tag's: the guard lists, as warnings, every
file under a package directory that changed since the tag, for the
operator to judge before the registries that already carry the version
(built at the tag) are joined by ones built here. The attestations and
the image's `revision` name the dispatched commit, which built the files.
The GitHub Release must not be immutable for the assets to land (it is
not; the setting is off). `post-publish-smoke.yml`'s `workflow_run`
trigger ignores a release run from a branch; the `smoke` job dispatches it
with the version.

A rehearsal runs the same file with nothing submitted:

```sh
gh workflow run release.yml --ref main -f dry_run=true
```

Every job builds, checks and reproduces as in a release. Skipped: the
attestations (so release-assets copies no provenance bundle), the GitHub
Release upload, the image push (the index is built into a local OCI layout
instead), the Docker Hub copy, the Go tag and proxy warm, the RubyGems,
crates.io and NuGet credential exchanges and pushes, the PyPI upload, and
the smoke dispatch. npm runs `npm publish --dry-run` (left out when the
registry already serves the version: npm 11.3 and later refuse it even
as a dry run), crates.io `cargo publish --dry-run`, Maven `deploy
-DskipUpload=true -Dgpg.skip=true` (the central-publishing-maven-plugin
builds, tests and writes the bundle Central would receive, which goes
into the `dry-run-maven` artifact, and uploads nothing; signing is
skipped: the job runs under the `maven-central-dry-run`
environment, which GitHub creates on first use with no reviewer, and
which is handed none of the `maven-central` secrets, so a rehearsal from
`main` needs no approval and no branch allowance). A registry that
already carries the version reports it and builds anyway, so a rehearsal
on main after a release still builds every package; in a release the same
gate skips. What each job would have uploaded is a workflow artifact on
the run, kept 30 days: `dry-run-pypi`, `dry-run-npm`, `dry-run-maven`
(the jars, unsigned), `dry-run-rubygems`, `dry-run-crates`,
`dry-run-nuget`, `dry-run-image` (the OCI layout) and
`dry-run-release-assets` (the files and `SHA256SUMS` the GitHub Release
would carry). A registry that is not bootstrapped (BOOTSTRAP.md) builds
nothing and uploads nothing, in a dry run as in a release. Without a
`tag`, the image name and the
PHP pin layout use `v` + `version.txt`; `-f tag=vX.Y.Z -f dry_run=true`
rehearses a completion.

A rehearsal from main mid-cycle has no release branch, so after a core
or server change the committed module copies, every `aprv.wasm.sha256`,
Node's component pin and `php/SHA256SUMS` still name the last release
(run 37390260059 stopped at build-wasm's pin check for that). In a dry
run without a `tag`, each job that reads them writes them first in its
own checkout, the way `release-please.yml`'s `refresh-wasm-copies` would
on the release branch, from this run's files: `build-wasm` runs
`tools/refresh-wasm-pins.sh` before its pin check and prints a warning
naming the files that would change, `publish-maven` (the -wasm build,
after checking the component's hash) and `publish-rubygems` run the same
script before their builds, and `php-binaries` writes `php/SHA256SUMS`
from this run's two Linux binaries before its checks, warning if it
changed, which then prove the file's grammar and layout but compare the
binaries with themselves. Nothing is committed or pushed. Such a dry run
proves nothing about the pins, since it refreshes them; from a release
branch, a warning there means release-please did not refresh a file.

A dry run with a `tag` rehearses a completion, and the real completion
refreshes nothing, so it skips these steps and checks the committed pins
exactly as that run will: stale pins fail the rehearsal as they would
fail the completion. A tag run never takes them either, so there the pin
check still refuses a tree the release branch did not refresh.

PyPI, npm and NuGet need no refresh: their builds take the module from
`APRV_WASM` / `APRV_COMPONENT` and write or skip the pin themselves.
`tag-go-module` only checks that the Go copy and its pin are committed,
and pushes nothing in a dry run.

## release-please.yml

On every release-please PR: `release-branch-wasm` builds the module and
component from the branch, `release-branch-server` builds the two Linux
musl binaries (read-only), and `refresh-wasm-copies` runs
`tools/refresh-wasm-pins.sh` (every tracked copy of `aprv.wasm` and every
`aprv.wasm.sha256` and `aprv.component.wasm.sha256`, each copy checked
against its pin) and writes `php/SHA256SUMS` with `sha256sum` over the two
Linux binaries laid out as `v<version>/<asset>` (macOS and Windows get no
line: OD-06). It commits all of that once. The lock step updates the
workspace and `rust/fuzz`; `rust/ffi` has no lockfile of its own now.

## Other workflows

- `post-publish-smoke.yml`: a `packagist` leg installs the published PHP
  package, runs `vendor/bin/aprv-install`, and runs
  `.github/smoke/packagist-smoke.php`. `release.yml` names `php` in the
  `registries` it dispatches only when Packagist knows the package (any
  answer but a 404), so the leg is skipped until the repository is
  submitted there (BOOTSTRAP.md). A manual dispatch with the default
  `registries` still runs it.
- `benchmark.yml` (manual): a `module` job builds the module and a
  `server` job the static binary. Every host benchmark places the module
  as ci.yml does, and PHP benchmarks both transports over the binary.
- `codeql.yml`: Go, Swift and .NET compile against an empty stand-in
  `aprv.wasm`. CodeQL never runs what it builds, and without a file there
  the library is left out of those three databases. The java-kotlin build
  also compiles `java-wasm/src/main/java` through that pom's
  `default-compile` execution alone, which needs no module;
  `src/main/java11` compiles only against Endive's class generated from
  the real module and is not scanned.
- `nightly.yml`: `rust-fuzz-openssl` fuzzes every target over an ASan
  OpenSSL, with each target's output kept on the runner; a finding prints
  the target and the input's SHA-256, and `.github/scripts/fuzz-finding.sh`
  seals the input and report with age (R37); `java-differential` runs `tools/differential.sh` (lane A3)
  over a module built from the commit; `java-wasm-s390x` runs the -wasm
  artifact's Endive cases and ABI tests on a big-endian JVM (an s390x
  Temurin under QEMU user emulation, forked by surefire through a
  wrapper); `java-vendors` calls `java-vendors.yml` with the whole
  vendor matrix, a failed leg failing the run; `corpus` is described
  above.
- `support-matrix.yml`: weekly (Monday) and on demand, runs
  `tools/support-matrix.mjs --check`, writes the vendor statuses to the
  job summary, and fails when a line SUPPORT-MATRIX.md lists as tested,
  and not as a floor or kept, is past its end of life. It warns, without
  failing, when a supported line is newer than the newest one tested,
  Erlang/OTP and Elixir included (from `elixir-ffi`'s matrix).
- `apple-pki-watch.yml`: daily and on demand, runs
  `tools/apple-pki-watch.mjs` against `tools/apple-pki-watch.json` and,
  on a change, opens or comments on one issue; a network failure fails
  the run instead. It reports only. What it watches and what to do on
  an alert: CONTRIBUTING.md, "Apple PKI watch". `apple-root-watch.yml`
  still checks the three pinned roots' bytes against `certs/`.
- `apple-revocation-watch.yml`: daily and on demand, runs
  `tools/refresh-apple-revocations.mjs --check` with `contents: read`
  only. It fails on a new, vanished or reappearing entry on one of
  Apple's revocation lists, a changed reason, a list the tool refuses, a
  list past its `nextUpdate`,
  or a WWDR intermediate on the PKI page that is not an issuer in
  `certs/revocations.json`; a newer list alone goes to the job summary.
  The owner then runs the tool without `--check` and opens the pull
  request (docs/design/revocation.md §5).
- `scorecard.yml`: OpenSSF Scorecard, weekly and on pushes to `main`,
  with `publish_results` (so the workflow keeps to Scorecard's
  restrictions) and its SARIF uploaded to code scanning.
- `dependabot.yml` watches `java-wasm/`, `rust/server/`'s image bases,
  and `rust/server` with `rust/bindings/abi/tests` as one cargo entry
  (their exact wasmtime pins move together). It ignores `openssl-src`
  majors and `>= 400.1.0` (OpenSSL 4.1), `foreign-types`
  `>= 0.4.0` (its traits must be the ones the openssl crate's types
  implement, so it moves with the openssl crate; rust/openssl/CI-NOTES.md
  item 15), `wit-bindgen` (moves with the toolchain's CLI) and
  `golang.org/x/sys` `>= 0.48.0` (each raises Go's 1.25 floor).

## Why the smoke jobs fetch the tag themselves

`post-publish-smoke.yml` runs on `workflow_run` after `release.yml`, and
every leg tests the published version with the smoke program and
fixtures of the release tag. The tag name comes from the triggering
run (`github.event.workflow_run.head_branch`), which CodeQL's
`actions/untrusted-checkout` query treats as a pull request's head: any
`actions/checkout` whose `ref:` is derived from it is reported as a
checkout of untrusted code, however the value was checked on the way.

The `resolve` job is the actual control. It accepts only a release run
that a tag push or a dispatch started (`release.yml` has no
`pull_request` trigger), only a version made of digits, letters, dots
and hyphens, and only a `v<version>` that exists as a tag of this
repository (`gh api repos/<repo>/git/ref/tags/v<version>`). The ref is
therefore repository-controlled.

Because CodeQL's taint tracking cannot see that check, each leg checks
out the default ref with `actions/checkout` and then switches to the
tag in a run step, `git fetch --depth 1 origin refs/tags/$REF` and
`git checkout --detach`, with the name in an environment variable. The
tree each leg tests is the same as before, the credentials are still
not persisted, and no permission changed. The repository is public, so
the fetch needs no token. The same shape is used in all ten legs, not
only the two CodeQL reported, so the workflow has one way to reach the
tag.

## release-please.yml's literal branch

The release branch jobs check out
`release-please--branches--main--components--apple-purchase-receipt-verifier`
by its literal name rather than by the branch the release-please action
reports. The name is the manifest-mode form: the base branch plus the
`package-name` from `release-please-config.json`, which the action adds
even though `include-component-in-tag` is false. The release-please
job fails if the action opened any other branch, and
`release-branch-server` and `refresh-wasm-copies` fail unless the branch
still points at the commit `release-branch-wasm` built.

## Pins held on purpose, and what reopens them

None of these is a version toolchain-watch can compare with a registry,
so each one names the event that should send someone back to it.

- **clang-18 in `ruby-fuzz`.** The job installs `clang-18` and
  `libclang-rt-18-dev` from Ubuntu's archive and builds ruzzy with them,
  since ruzzy compiles against clang's libFuzzer and sanitizer runtimes.
  Ubuntu 24.04, today's `ubuntu-latest`, carries those packages.
  Revisit when `ubuntu-latest` moves to a newer Ubuntu: the packages may
  be gone, and the job then needs the clang that release ships, or the
  runner pinned to `ubuntu-24.04`.
- **`macos-15-intel`.** The older of GitHub's two Intel macOS images; it
  stays because a run there says more about the floor than one on
  `macos-26-intel`. `release.yml` builds the `x86_64-apple-darwin` `aprv`
  binary on it, and a push to main runs `python` on it. When GitHub
  retires it, move to `macos-26-intel`. When that goes too, the binary can
  be cross-built from an arm64 runner (the target ships with rustup, and
  the macOS SDK builds both), but nothing then runs it on real Intel
  hardware, so the release notes or SUPPORT-MATRIX.md would have to say
  the x86_64 macOS binary is built and not tested.
- **workerd `compatibilityDate` and `compatibility_date`.** workerd
  chooses its behaviour by this date, not by its own version, so the
  dates in `node/runtime-smoke/workerd.capnp` and
  `node/bench/memory-workerd.mjs` (2026-08-01) and in
  `node/examples/cloudflare-worker/wrangler.toml` (2026-09-22) are
  behaviour pins. Moving the workerd version, which toolchain-watch
  reports, changes nothing they select. Move a date on purpose, as its
  own change, after reading the compatibility flags that turn on between
  the old date and the new one; workerd refuses a date newer than the
  release that runs it.

## Maven Central answers 429

On 2026-12-01 and 12-02 Maven Central refused requests from the runners
with 429, and with 404 for artifacts that exist, in ten jobs across
eight runs (`main` after #613 and after #621, the pull request runs of
#621 and #627, and Dependabot's #606, #619, #623 and #626). Each died
resolving a plugin or fetching a jar, before any test. A job is exposed when its Maven cache is cold, and
setup-java keys that cache on every `pom.xml`, so one changed pom sends
every Java job to Central at once.

Maven's resolver already retries a 429: three times, waiting 5, 10 and
15 seconds, which is the 30 seconds those jobs took to fail. The
repository root's `.mvn/maven.config` raises the count to 8, about three
minutes of waiting, for every Maven build under the root. Maven finds
that file from `java/`, `java-wasm/`, `java-bench/`, `jvm-interop/` and
the Spring Boot sample, with or without `-f`. It names no mirror, so
where the artifacts come from is unchanged. The property is the 3.9
resolver's (`aether.connector.http.retryHandler.count`); Maven 4 spells
it `aether.transport.http.retryHandler.count`.

It is a longer wait, not a cure: a refusal that outlasts three minutes
still fails the job. Maven records a refused artifact as absent, so a
re-run of the failed jobs is the remedy then, once, when the job died
before a test ran.

It kept happening. #640 moved junit-jupiter to 5.14.5 and the Endive
plugin to 1.3.0, and in the next two days 429s failed two of its own
jobs, `main`'s run after the merge (`java-distroless`, after 16 minutes
of retries) and both nightlies (`java-vendors` on three JDKs, issue
#641). setup-java restores its Maven cache by the exact key and has no
fallback, so after any pom change every Java job starts empty.

So no job asks setup-java to cache any more. Each Java test job runs
`.github/actions/maven-cache` once, after setup-java: `actions/cache`
on `~/.m2/repository`, keyed on the job id and every `pom.xml`, with
two `restore-keys`: the job's own earlier caches, then anyone's. A pom
change now restores the newest earlier cache, and the job fetches only
what the change added. The job id is in the key because an exact hit
saves nothing: with one key for every job, the first job to save
decided what the cache held, and the others kept fetching the plugins
only they use. Where a job's matrix legs resolve different artifacts
(`java-spring-boot`'s Boot versions, `java-wasm-consumers`' consumers),
the leg is in the key too: on 2026-12-09 the Boot 4.2.0 leg restored a
cache saved by another Boot leg and fetched Boot 4.2.0 from Central,
which answered 429. The spike poms under `docs/evidence/` stay out of the
hash, since no job builds them. The path and the prefix are spelled the
way setup-java spells them, so the caches it saved before this restore
too. A cache only grows: an old version stays in it after a bump. When a
restore gets slow, deleting the `setup-java-Linux-*-maven-*` caches
starts it again from one cold run.

Every Maven job but two runs the action. The nightly `corpus` job's
java-wasm leg and `benchmark.yml` joined on 2026-12-15, after the corpus
leg failed the 2026-12-13 nightly on a 429 for the Endive plugin. The
two left out are deliberate: `release.yml`'s publish job never caches,
and the post-publish Maven smoke resolves the released artifact from
Central the way a consumer would.

`java-distroless` also fetched the JUnit console launcher with `curl`,
outside `~/.m2`, so no cache ever held it and all four legs asked
Central for it on every run. One leg failed that way on 2026-12-15. It
now comes through `mvn dependency:copy`, which retries like the rest of
Maven and lands in the cache; the step still checks its SHA-256.

`tools/toolchain-watch.mjs` reads Maven Central too, and one 429 ended
its 2026-12-15 run with no report. Its requests now retry a 429, a 5xx
or a network error up to five times, after `Retry-After` or 5, 10, 20
and 40 seconds.

## Owner-side and open

- Repository variable: `APRV_PUBLISH_CRATES` (OD-03). The corpus
  calls (OD-05) are pinned in `fixtures/corpus.json`, not in a
  variable. BOOTSTRAP.md has the rest: the `docker-hub` environment, and
  making the GHCR package public after its first push.
- Go's and Swift's committed copies of the module (R14) are Phase 7
  work. Until they exist, `tag-go-module` refuses to tag.
- The -wasm jar does not yet carry the licence texts of the code
  compiled into the module: a Java package change (`pom.xml` resource from
  `../licenses/wasm` and a test), written up in `java-wasm/CI-NOTES.md`,
  "Release". `tools/check-licence-copies.mjs` needs no Java entry, since
  the pom reads the source in place.
- Branch protection (or the ruleset) on `main` should require the one
  status check `ci-ok` from GitHub Actions and drop every other `ci.yml`
  check from the required list. An agent cannot change that setting.
