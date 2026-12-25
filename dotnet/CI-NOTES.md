# CI notes for the .NET package over aprv.wasm

For the integrator. This lane does not edit `.github/`; these are the
changes `dotnet/` needs there and in the root documents. Results quoted
here were measured on Linux x86-64 with the release module (the 0.7 core,
rust-core b0a7f3d, 2,764,700 bytes), and are in
`docs/evidence/2026-09-29-dotnet-host.md`. `docs/evidence/2026-09-29-dotnet-host/scripts/g1.sh`
runs the whole re-check for a new module as one command.

## What the build needs

- **A new package, `Wasmtime` from nuget.org** (48.0.2 then, 50.0.1 from
  2026-12-01, 50.0.5 from 2026-12-22, 51.0.2 since 2026-12-25), is the
  library's only dependency (`Directory.Packages.props`). It is 200 MB unpacked, all
  platforms' native libraries included, so the first restore on a runner is
  the slow step. `System.Security.Cryptography.Pkcs` and
  `System.Formats.Asn1` are no longer restored. Every `packages.lock.json`
  under `dotnet/` was regenerated, so locked-mode restore still holds.
- **The module is not committed** (owner rule on large files). The build
  embeds `dotnet/src/ApplePurchaseReceiptVerifier/wasm/aprv.wasm`, which is
  in `dotnet/.gitignore`, or the file `APRV_WASM` names instead; a missing
  file is a build error that says so. `wasm/aprv.wasm.sha256` (`sha256sum`
  format, the 0.7 core module, 2,764,700 bytes) is committed and names
  the file that belongs there. Two ways to put the release's build in place:
  - copy it to that path and refresh the hash with
    `sha256sum aprv.wasm > aprv.wasm.sha256`; or
  - set `APRV_WASM=<path to aprv.wasm>` for the build. The project then
    embeds that file and writes its hash beside it, so nothing in the tree
    changes. `publish-nuget` already exports `APRV_WASM` after checking the
    file against build-wasm's SHA-256, so its existing Pack step needs no
    change, and `dotnet pack` takes the file lane D's release job provides.
    The override was checked here by building with a different module (the
    stand-in plus one custom section): the assembly embedded that file and
    its hash check passed.
  The `dotnet` test job has to put the module in place (or set `APRV_WASM`)
  before `dotnet test`. The assembly checks the hash again the first time a
  verifier is created.
- **`wasm-copies`** need not look at `dotnet/`: no copy of the module is
  committed here.
- **Licence texts.** `dotnet/licenses/` (OpenSSL, wasi-libc with its
  Apache-LLVM, Apache and MIT texts, Rust std, musl) is packed into the
  nupkg under `licenses/`. They are copies of `node/licenses/`; OpenSSL 4.0.4
  ships no NOTICE file. Refresh them with the toolchain's pins.

## Jobs in `ci.yml`

| Job | Change |
|---|---|
| `dotnet` (ubuntu, windows, macos; net8.0, net9.0, net10.0 then; net8.0, net10.0, net11.0 since 2026-12-01) | Command unchanged: `dotnet test -c Release` in `dotnet/`. With the release module all 384 conformance cases pass and so do the other 215 tests (599 in all), on .NET 8 and 10 (.NET 9 was last run at 524 of 524 with the 311 cases of G1). Run here on Linux with .NET 8.0.31 and 10.0.12, and on .NET 9.0.20 as a self-contained publish of the test project; Windows and macOS were not run: the `win-x64` and `osx-arm64` Wasmtime libraries are untested here |
| `dotnet-mono` | Unchanged and still meaningful only as far as it goes: `monop` reflects the netstandard2.0 assembly, which proves it loads and not that it runs. Running the wrapper on Mono needs Mono to find `libwasmtime` (it does not read NuGet's `runtimes/` folders), which was not tried; a job for it should copy `runtimes/linux-x64/native/libwasmtime.so` beside the test binary and set `LD_LIBRARY_PATH`. No Mono here |
| `dotnet-roots` | Deleted in Phase 7 (below) |
| `dotnet-trim` | Unchanged command. The sample was rewritten to read verdicts from the endpoint's `status` and passes here: `dotnet publish samples/TrimAotSmoke -c Release -warnaserror` (net9.0 then, net11.0 since 2026-12-01; self-contained, trimmed, `linux-x64`) then running it prints `trimmed smoke ok`. Wasmtime is trim-clean under `-warnaserror` in that configuration |
| `dotnet-fuzz` | Unchanged: `./run.sh all 60`. It builds and runs against the new library; 15 s per target here gave 0 crashes and 0 invariant failures (json 173,909 runs, receipt 44,333, receipt-base64 51,220, jws 32,611, endpoint-json 75,738). SharpFuzz instruments .NET IL only, so the module is a black box to it; the README says so. `dotnet/bench` builds (its `decodeBase64` row has no successor: the package has no public decoder) |
| `dotnet-format` | Unchanged: `dotnet format --verify-no-changes --severity info` is clean |
| `one-implementation` | `--enforce dotnet` fails today with 14 hits, all of one kind: `X509Certificate2` in `Config.cs`, `AppleRootCertificates.cs` and `Internal/Certificates.cs`. That type is the public 0.7 API (`Config.Roots`, `Config.Builder.Roots`, `AppleRootCertificates.Bundled`), which the lane brief keeps, and here it only carries DER in and out. Either the checker's `.NET X.509/CMS/ASN.1` pattern drops `X509Certificate2?` (the rest of it, `Pkcs`, `Formats.Asn1`, `AsnReader`, `SignedCms` and the signature APIs, has 0 hits), or the API changes in a breaking release; an owner call. Everything else the gate looks for is gone from `dotnet/src` |
| new, optional `dotnet-corpus` | `dotnet build -c Release dotnet/tools/CorpusRun`, then `CorpusRun calls <calls.jsonl>` per corpus and the reference rows' `same.py`, wherever the corpora live (they are not in the repository). The result here was 6,179 of 6,179 rows byte for byte identical to the module's own rows, 0 traps (`scripts/corpus.sh`) |

The post-publish smoke for NuGet should restore from nuget.org into an
empty package folder on `ubuntu-latest` and run a receipt through the
default `Config`; `.github/smoke/nuget-smoke` is that consumer
(`post-publish-smoke.yml`). Its 0.7-API ancestor,
`docs/evidence/2026-09-29-dotnet-host/Consumer`, printed
`endpoint: "status":0` for the genuine G5 receipt from a local feed on
.NET 10.

## Wasmtime advisory GHSA-mghf-wjfp-p5xm (2026-11-03)

Cranelift on aarch64 can miscompile a `br_table` with more than about
256k targets into a jump to an offset the module chooses. The fixed
releases are wasmtime 36.0.19, 48.0.7 and 49.0.4; 50.0.0 came out after
them and is not affected. The `Wasmtime` package on nuget.org stopped at
48.0.2 then, inside the affected range, so `linux-arm64`, `osx-arm64` and
`win-arm64` ran an affected compiler. nuget.org has had 50.0.1 since
2026-11-06, and `Directory.Packages.props` moved to it on 2026-12-01,
which closes this advisory for the package.

Not exploitable through this library. The bug needs an attacker to
supply the Wasm module, and the only module this assembly compiles is
its embedded `aprv.wasm`, checked against its pinned SHA-256 before it
loads. Caller input reaches that module as data, never as code.

Wasmtime 50.0.1 was itself behind the server crate, which left it for
50.0.2 over RUSTSEC-2026-0566 to -0573. Their descriptions name WASI,
the component model, builds without the `gc` or `threads` feature, the
GC heap and a host function called from outside WebAssembly. This
wrapper compiles one pinned core module and defines one host function,
`random-get`, which that module calls. The package left 50.0.1 for
50.0.5 on 2026-12-22 (below), which closes these too.

## Wasmtime advisories RUSTSEC-2026-0691 to -0693 (2026-12-17)

GHSA-gcf4-4grr-pjg8, GHSA-pjcp-54pf-p75p and GHSA-2fwf-9c8x-wc25, fixed in
wasmtime 36.0.25, 48.0.12, 50.0.5 and 51.0.2. nuget.org published
`Wasmtime` 50.0.5 and 51.0.2 on 2026-12-19; `Directory.Packages.props`
moved to 50.0.5 on 2026-12-22, the patch on the line this package already
shipped, and to 51.0.2 on 2026-12-25 (below). OSV lists no advisory
against crates.io `wasmtime` 50.0.5 or 51.0.2; at 50.0.1 it listed these
three, RUSTSEC-2026-0566 to -0573 and RUSTSEC-2026-0633 to -0648.

None of the three is reachable from this wrapper as written:

- **-0691**, a nested Wasm entry on an async fiber, needs async support.
  `AprvRuntime` builds `new Engine()` with no `Config`, and calls every
  export with the synchronous `Function.Invoke`. `random-get` does
  re-enter the module (it calls `cabi_realloc`), but on the caller's own
  stack, not on a fiber.
- **-0692** is in Winch. The default engine compiles with Cranelift, and
  nothing here sets a compiler strategy.
- **-0693** needs Wasm GC references on the stack. The pinned module's
  68 types are all function types over numeric values: no struct, array
  or reference type. Each `Store` belongs to one `AprvInstance`.

The `dotnet list package --vulnerable` check cannot see any of these: the
advisories are filed against the crate, not the NuGet package.

## Wasmtime 51.0.2 (2026-12-25)

The first 51 release on nuget.org, published 2026-12-19T23:30Z and taken
at five days old, which the owner accepted on 2026-12-25. Against 50.0.5:

- The .NET code differs in two places: `new Engine(Config)` throws a
  `WasmtimeException` for an invalid configuration, and `TrapCode` gains
  values 54 and 55. This wrapper calls `new Engine()` and reads no trap
  code.
- The same target frameworks, dependencies and six native libraries, with
  the same glibc floors. The package grew from 52.06 to 52.29 MB and is
  still about 200 MB unpacked.
- Measured on Linux x86-64 with the release module `281c1803...42b4`: the
  2,670 tests pass on .NET 8, 10 and 11, and all 6,179 corpus rows are
  byte for byte the ones 50.0.5 gives and the ones the module gives under
  Node. Over three runs each, on a shared machine, compile time was
  1.8 to 2.2 s against 2.2 to 2.5 s and a later instance 3.6 to 3.7 ms on
  both, but for one 51.0.2 run at 5.9 ms. Resident memory was about 4 MiB
  higher at 32 instances.

Only the `linux-x64` library was run here. CI adds `win-x64` and
`osx-arm64`; no job runs `linux-arm64`, `win-arm64` or `osx-x64`.

## The SDK pin and Dependabot (2026-12-01)

`dotnet/global.json` pins SDK 11.0.101 with `rollForward: disable`, and
every workflow step that restores under `dotnet/` installs it with
`global-json-file`. Two failures led here.

- **A floating SDK broke `main` from outside.** Each SDK build bundles its
  own implicit `Microsoft.NET.ILLink.Tasks` version per target, and that
  version is in the lock files. With `10.0.x` in the workflows, a monthly
  SDK patch changed what restore asked for and locked mode failed with
  NU1004 on lock files nobody had touched. The pin moves the SDK only in a
  commit that rewrites the lock files with it.
- **Dependabot's `nuget` entry never opened a pull request.** Its log of
  2026-11-28 shows both causes. The updater had SDKs 8.0.424, 9.0.317 and
  10.0.400 and found no `sdk` property in `global.json`, so it restored
  with 10.0.400 and asked for ILLink 8.0.30 where the lock held 8.0.34.
  And it runs on Actions, where `GITHUB_ACTIONS` is `true`, so
  `Directory.Build.props` put its restore in locked mode: every restore
  after it edited a version was refused (`xunit.v3 version has changed
  from [4.0.2, ) to [4.0.3, )`), which is the restore that rewrites the
  lock file. Now the updater installs the SDK `global.json` names, and
  locked mode is off when `DEPENDABOT_JOB_ID` is set.

Checked with SDK 11.0.100 on a tree with one package version edited:
`GITHUB_ACTIONS=true dotnet restore` fails with NU1004, and the same
command with `DEPENDABOT_JOB_ID` set restores and rewrites the two test
projects' lock files. Not checked: a real Dependabot run, which happens
only from `main`. Read the first `nuget` run's log after this merges.

A new SDK arrives as a `dotnet-sdk` pull request that edits `global.json`
alone, and its CI is red until the four restores in CONTRIBUTING.md's
lockfile table are rerun with that SDK and pushed to the same branch.

GitHub's own "Automatic Dependency Submission (NuGet)" run restores every
project with whatever SDK the runner image carries and reads no
`global.json` below the repository root. Once the image's 11.0 SDK is not
the pinned one, its restores under `dotnet/` fail. That workflow is not
ours to configure; before the pin the same mismatch failed it with NU1004.

## Platforms and the musl note

- Wasmtime 51.0.2, like 50.0.5, 50.0.1 and 48.0.2, ships native libraries for `linux-x64` (glibc 2.28),
  `linux-arm64` (glibc 2.18), `osx-x64`, `osx-arm64`, `win-x64` and
  `win-arm64`. There is no `linux-musl-*` build, no 32-bit build, no
  ppc64le, s390x or riscv64.
- On Alpine, .NET falls back from `linux-musl-x64` to `linux-x64`, whose
  library needs `libc.so.6` and `ld-linux-x86-64.so.2`; without `gcompat`
  the load is expected to fail. That is documented in the README, with
  `aprv-server` as the answer for Alpine users. It was not run here (no
  Alpine, no Docker daemon), so if a leg is added it should assert the
  documented failure message rather than a pass.
- `netstandard2.0` compiles and its assembly loads on .NET 8, 9 and 10 (the
  Floor project). .NET Framework, Mono and Unity did not run.

## Rows for the root documents

- `SUPPORT-MATRIX.md`, .NET row: floor "netstandard2.0, tested on net8 and
  later (net8.0, 9.0 and 10.0 on Linux x86-64)"; platforms as above; the
  Alpine limitation.
- `BENCHMARKS.md`: the .NET column loses `decodeBase64`.
- The CHANGELOG entry comes from the lane's `feat(dotnet)!:` commit and its
  `BREAKING CHANGE:` footer.

## Phase 7

`Internal/AppleRootData.cs`, `tools/GenerateRootData` (and its solution
entry) and the public `AppleRootCertificates` class with its `Bundled()`
are gone: Apple's three roots live only in the module. `Bundled()` was
removed rather than made to return an empty list, because an empty
"Apple's roots" list would turn "Apple's roots plus mine" into "mine
only" without a compile error; the README's "Upgrading from 0.7" table
says what replaces it. `Config.Defaults().Roots` stays empty.

| Where | Change |
|---|---|
| `ci.yml` `dotnet-roots` | delete the job: no generator and no generated file are left. |
| `one-implementation` | the .NET allowlist keeps `Config.cs` (`Config.Roots` and `Config.Builder.Roots` are `X509Certificate2`, the 0.7 API; only `RawData` reaches the module) and `Internal/Certificates.cs` (rebuilds an `X509Certificate2` from the DER `Config.Roots` hands back; no chain, key or signature). The `AppleRootCertificates.cs` entry is stale and must go. |
| `.github/smoke/nuget-smoke/Program.cs` | changed on this lane: the `AppleRootCertificates.Bundled().Count != 3` check is gone; the empty-`Roots` assertion and the genuine receipt stay. |
| `release.yml` `publish-nuget` | nothing: the package never listed the roots as a packed file. |

Verified here with G1c (`a35b9fce...40a1`): `dotnet test` project on
net10.0 and net8.0, 592 of 592 each (377 conformance cases plus 2
registry checks among them; two roots tests went with `Bundled()`), the
floor project 9 of 9 on net10.0 and net8.0, the corpora 6,179 of 6,179
identical through `tools/CorpusRun`. The net9.0 floor leg was built but
not run: no .NET 9 runtime here.

G1d (the final module, `4e9d2d85...c9dd`, 384 cases): `dotnet test` project 599 of 599 on net10.0 and net8.0 (384 conformance cases and 215 others), the floor project 9 of 9 on both, `dotnet format` clean, the corpora 6,179 of 6,179 identical (`docs/evidence/2026-09-29-dotnet-host/results/corpus.txt`), no wrapper change.


## The first Windows and macOS runs (run 36581848218)

- **`dotnet (windows-latest)`: the net9.0 and net10.0 test hosts exited with
  -1073740791 (`0xC0000409`).** Diagnosis from the logs and the upstream
  report (bytecodealliance/wasmtime-dotnet#374): since .NET 9 the SDK marks the
  generated apphost `/CETCOMPAT`, which turns on the hardware shadow stack, and
  Wasmtime's Windows trap recovery restores a thread context the shadow stack
  does not know, so Windows fail-fasts the process on the first guest trap.
  The log fits: net8.0 (apphost without the flag) passes the same tests with
  the same traps, the Floor tests (no trap anywhere) pass on all three
  runtimes, the crashed hosts ran 2.9 s and 8.4 s against 14.5 s for the passing
  net8.0 host, and the summary counts only 635 passed tests (594 of net8.0 and 27
  of the Floor runs, so 14 from the two crashed hosts). Several tests make the
  module trap on purpose (`AbiTests`, `FacadeTests`). Fix: `<CETCompat>false</CETCompat>` in
  `ApplePurchaseReceiptVerifier.Tests.csproj`; the flag lands in the apphost, so
  a build that reuses an old apphost needs `--no-incremental` to see it. Not
  established: no Windows machine here, so the fix is untested and the fail-fast
  sub-code was not seen. If the next run still crashes, run the net10.0 host
  under WER/ProcDump for the faulting address; the README documents the
  limitation for consumers.
- **`dotnet (macos-latest)`, osx-arm64:
  `PlatformTests.RepeatedVerificationDoesNotGrowUnboundedly`.** Diagnosed: a
  warm-up tail, not retention. The runs failed different runtimes (net10.0,
  then net8.0, then net8.0, and on PR #187 head 45815dc net9.0 and net8.0 while
  net10.0 passed), never Linux, where every figure reads 0.0 B per call. The
  figures of that last run, from the failure message:
  - net9.0 (9.0.20): 1,533.2 B per call (27 us each) in the measured window;
    the whole path measured again 0.0 B; clock -5.5, UTF-8 encoding 0.0, taking
    and returning an instance 0.0, lowering alone 5.5, export with a
    pre-lowered input 0.0, that plus the post-return 0.0, the whole native call
    0.0, reading the answer 0.0 B; 0 of 200 dropped results alive; the same
    pooled instance; store caches 10/1/0.
  - net8.0 (8.0.31): 3,504.6 B per call (105 us each); the whole path again
    -0.7 B; the pieces -5.9 to 16.5 B (one piece, -3,413.1 B, is a window that
    shrank); the same other facts.
  The growth exists only in the first window after the warm-up and is gone
  when the identical path is measured again, and no piece keeps anything, so
  it is the runtime's tiering and caches settling later on osx-arm64 than the
  400 ms warm-up allows. A per-call leak would be in the second window too.
  Earlier ideas that the figures ruled out: the linear memory of 262,144 B is
  the stub module's four pages on every platform, nothing in Wasmtime .NET
  48.0.2 or the wrapper's managed path keeps anything per call, and the
  time-control (an idle stretch as long as the calls) never grew.
  The test now judges the steady state: up to three consecutive windows of the
  whole path, passing on the first within the budget (256 B per call, net of
  the allocation control) and failing only when every window exceeds it, with
  every window's figure and the piece breakdown in the message. The budget is
  unchanged and there is no skip. A real leak grows in every window and still
  fails: injected leaks of 256 and 1,500 B per call fail on Linux in all three.
- **The same test on macOS after the steady-state change (2026-10-12).** The
  warm-up diagnosis above does not hold for the failures that followed it.
  From 2026-10-01 to 2026-10-12, nine `dotnet (macos-latest)` jobs failed
  it, of 263 that finished after the change (3.4 %).
  Each was one test host of three (net8.0 twice, net10.0 seven times), and in
  each the three windows and the whole path measured again read 808 to
  1,604 B per call, none falling toward the budget (on main at 3e222169:
  1,483.6, 1,458.8, 1,464.3 and 1,475.2 B). More windows or a longer warm-up
  would read the same, and a macOS budget above those figures would pass a
  real leak. The figures point at the reading instead: taking and returning
  an instance allocates one 32 B stack node per call and keeps none, yet reads
  26.6 to 37.6 B per call in every failing host (0.0 on Linux), and 0 of 200
  dropped results are alive there. In those hosts `GC.GetTotalMemory` counts
  some of what the path allocated and dropped, and the allocation control
  (100 B arrays with no references) reads 0 beside it, so it cannot take that
  out.
  The test now reads each window twice: `GC.GetTotalMemory` as before, and
  the bytes a compacting full collection marked
  (`GCMemoryInfo.PromotedBytes`), each net of its own control. A window passes
  when either reading is within the budget, and the message prints both for
  every window, both controls and every piece. A leak is live under both:
  a 256 B array kept per call reads 253.3, 256.0 and 256.0 B under each on
  Linux and fails. That the marked bytes stay at 0 on the macOS hosts is not
  established: no macOS machine was used, so the PR's macOS legs are the first
  measurement, and a failure with both readings high would mean the growth is
  reachable after all.
  The budget is now 128 B. The sentence above about a 256 B leak was wrong:
  a 256 B array per call reads 253.3 B in the first window (the list holding
  the arrays grows its own array there once) and passed at a 256 B budget; at
  128 B it fails on net8.0, net9.0 and net10.0. A 128 B array per call reads
  about 125 B and passes, so the test now catches about 131 B per call and up.
  Figures and sources: `docs/evidence/2026-10-12-dotnet-growth-test-macos.md`.
