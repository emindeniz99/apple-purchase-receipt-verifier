# CI notes for the npm package over aprv.wasm

For the integrator. This lane does not edit `.github/`; these are the
changes `node/` now needs there and in the root documents.

## What the build needs

- `npm ci --ignore-scripts` still works: jco 1.44.0 and its dependencies
  need no install script (no `hasInstallScript` entry in
  `package-lock.json`).
- `npm run build` (and `npm test`, `npm pack`, `npm publish` through
  `prepack`) now runs `jco transpile` before `tsc`. It reads the component
  from `node/wasm/aprv.component.wasm`, which is gitignored and never
  committed (owner rule on large files). Every job that builds `node/`
  must first provide the rust-wasm job's `aprv.component.wasm`: set
  `APRV_COMPONENT` to its path (used as given), or copy it into place and
  update `node/wasm/aprv.component.wasm.sha256`, which the build checks the
  in-place copy against (it pins the G1c component, rust-core
  b863252, today). A missing
  file fails the build with a message saying so. The build prints the
  file's SHA-256 and writes it to `dist/generated/component.sha256`.
- `src/generated/` is build output and is gitignored.
- jco 1.44.0 writes its "sync fast path" by default: the four synchronous
  exports and `random-get` are called without Component Model task state,
  which only an async, composed or call-tracked component can observe. For
  the v0.14.0 component `aprv.js` went from 79,631 bytes (jco 1.43.0) to
  67,030, the three core modules and `interfaces/` stayed byte-identical,
  and `aprv.d.ts` names the import `aprv:verifier/host`, the name the glue
  reads, where it named the versioned one (2026-12-25). A trap still marks
  the instance, and the next call still gets a fresh one (`src/engine.ts`).

## Jobs to change in `ci.yml`

| Job | Change |
|---|---|
| `node` (Node 20, 22, 24, 26) | Unchanged command (`npm ci --ignore-scripts && npm test`). Needs the component provided first (above). With the G1c component (rust-core b863252): 810 of 810 tests, the 377 cases passing on both entry points |
| `node-runtimes` | Matrix becomes `node, bun, deno, workerd, edge`, and each leg runs `npm ci --ignore-scripts && npm run build && npm run runtime:${{ matrix.runtime }}`. The three `workerd-*` legs collapse to one: the package needs no compatibility flag, so the floor date and `nodejs_compat_v2` legs no longer test anything of ours |
| `node-runtimes-web` | Delete: the `/web` entry point runs the same module as `.`, and every runtime leg above smokes both entry points. The `test:runtimes:web` script is gone |
| `node-runtimes-fastly` | Delete (R5): Fastly Compute runs no WebAssembly. The `test:runtimes:fastly` script and the `@fastly/js-compute` dev dependency are gone |
| `node-fuzz` | Delete: `node/fuzz/` fuzzed the JavaScript DER, CMS and JWS readers, which are gone. The core's own fuzz jobs cover the parser now. Also drop the `/node/fuzz` entry in `.github/dependabot.yml` and `node/fuzz/**` in `.github/codeql/codeql-config.yml` |
| `node-roots-generated` | Deleted in Phase 7 (below) |
| `node-lint` | Unchanged. Its "link bench/bench.mjs" step still works: the bench no longer imports `decodeReceiptBase64` |
| new `node-browsers` | `npm ci --ignore-scripts && npm i --no-save playwright@1.56.1 && npx playwright install --with-deps chromium firefox webkit && npm run build && npm run runtime:browser -- chromium firefox webkit`. Only Chromium ran in the lane's container (`/opt/pw-browsers` has no Firefox or WebKit); Firefox and WebKit are untested |

`benchmark.yml`'s Node job is unchanged in shape; its output loses the
`decodeBase64` rows, since the package has no public decoder.

`release.yml`: `publish-npm` must build from the release's component, so
`npm run build` and `npm publish` both need `APRV_COMPONENT` set to the
component the release built (`aprv.component.wasm`), after checking its
SHA-256 against the release's. The `smoke-npm` job's tarball check can add
`dist/generated/aprv.core.wasm`, `dist/generated/aprv.js` and the nine
files under `licenses/` to the paths it requires.

## The copy of the module jco extracts

`jco transpile` writes the component's core module out as
`dist/generated/aprv.core.wasm`, and that file is not byte-identical to the
standalone core module: for the G1 module it is 3,005,461 bytes against
`aprv.wasm`'s 3,005,922 (for the round-13 stand-in, 2,966,655 against
2,967,116). `wasm-tools component new` rewrites the module's custom
sections when it wraps it: deleting only the `component-type` section
from the standalone module gives 2,966,609 bytes, still a different file.
The `wasm-copies` check therefore
needs to compare the npm package's copy against the core module embedded in
the release's component (or check `dist/generated/component.sha256` against
the component's published hash), not against `aprv.wasm` itself.

## Rows for the root documents

- `SUPPORT-MATRIX.md`, Node table, line 50: drop `node-runtimes-fastly` and
  `node-fuzz` from the Node 22 row, and name the new runtime legs
  (node, bun, deno, workerd, edge) plus `node-browsers`.
- `README.md` and `SUPPORT-MATRIX.md`: remove Fastly Compute and Akamai
  EdgeWorkers wherever they appear as supported JavaScript runtimes.
- `BENCHMARKS.md`: the Node column's `decodeBase64` row has no successor.
  The memory and timing results below are the G1 module's, on a shared
  and heavily loaded machine; rerun them on a quiet one for the table.
- The CHANGELOG entry comes from the lane's `feat(node)!:` commit and its
  `BREAKING CHANGE:` footer.

## Module drops: one command

`node scripts/g1.mjs DROP_DIR` builds from `DROP_DIR/aprv.component.wasm`
and runs `scripts/corpus.mjs` (the five corpora's pinned call files through
the package's host layer, compared byte for byte with
`DROP_DIR/rows/module-<corpus>.jsonl`). It stops at the first failure. It
runs no suite and no smoke: those run in `ci.yml` against the component
built from the commit. The nightly `corpus` job runs it; the timings and
memory scripts in `bench/` run on their own.

G1c (rust-core b863252, component sha256 `84fe428c…`), 2026-09-29, Node
22.22.2, the same counts as G1 and G1b had against their own rows:

| Corpus | Rows | Identical to the module's reference rows | Traps |
|---|---:|---:|---:|
| algorithms | 22 | 22 | 0 |
| cases | 153 | 153 | 0 |
| fuzz | 5,000 | 5,000 | 0 |
| hostile | 811 | 811 | 0 |
| substrate | 193 | 193 | 0 |

## Timing

Two runs of `node bench/bench.mjs` (median µs per call) and
`node bench/startup.mjs` (median of 7 fresh processes, ms), Node 22.22.2,
2026-09-29, on the shared 4-vCPU container with a load average of 17 to 22
from other work. Treat them as upper bounds; round 13 measured 1,343 µs per
g5 receipt through ABI v1 on a quiet run of the same container type.

| Call | Run 1 | Run 2 |
|---|---:|---:|
| `verifyReceipt`, g5 | 4,985 | 4,831 |
| `verifyReceiptEndpoint`, g5 | 5,035 | 3,856 |
| tampered signature, g5 | 3,334 | 3,971 |
| `verifyReceipt`, 187-purchase legacy | 31,480 | 31,091 |
| `verifyReceiptEndpoint`, legacy | 38,781 | 22,847 |
| tampered signature, legacy | 7,219 | 6,022 |

| Start-up step | Run 1 | Run 2 |
|---|---:|---:|
| `import` of the package | 29.9 | 43.3 |
| first `createVerifier` (compile, instantiate, `init`) | 153.3 | 134.5 |
| second `createVerifier` (instantiate, `init`) | 51.9 | 34.0 |
| first `verifyReceipt`, g5 | 62.2 | 48.4 |
| second `verifyReceipt`, g5 | 27.6 | 30.8 |

G1b, one run under a load average of 21 to 30: `verifyReceipt` g5
8,013 µs, endpoint g5 7,064 µs, tampered g5 6,767 µs, legacy 58,135 /
46,844 / 10,415 µs; start-up medians 52.4 ms import, 250.2 ms first
`createVerifier`, 59.7 ms second, 66.7 ms and 48.7 ms for the first two
g5 calls. These track the machine's load, not the module: the G1 and G1b
figures are both upper bounds. G1c, load average 8 to 12: g5 7,685 /
5,796 / 6,660 µs, legacy 31,035 / 38,165 / 5,771 µs; start-up medians
35.7 ms import, 142.6 ms first `createVerifier`, 38.0 ms second, 36.5 ms
and 30.1 ms for the first two g5 calls.

The facade copies at most `max_input_bytes` of an input into linear memory,
the number the module's `init` states (3,145,729, one over the receipt
cap); `test/abi.test.js` checks that a 4 MiB input
gets the module's own `TOO_LARGE` answer byte for byte and grows linear
memory by less than 4 MiB.

The facade adds nothing measurable over calling jco's bindings directly (a
g5 `verifyReceipt` at 9.9 to 12.3 ms through the facade against 11.7 to
12.3 ms raw, in the same loaded process).

## Memory (MIGRATION 4.3)

`node bench/memory.mjs` and `node bench/memory-workerd.mjs` (workerd
1.20260903.1, peak RSS of the whole `workerd test` process), G1c module:

| Runtime | Receipt | Call | Peak RSS |
|---|---|---|---|
| Node 22.22.2 | tiny (156 B of base64) | `verifyReceipt` / endpoint | 99 / 98 MiB |
| Node 22.22.2 | flat-max (3,145,704 B) | `verifyReceipt` / endpoint | 113 / 119 MiB |
| workerd | tiny | `verifyReceipt` / endpoint | 68 / 68 MiB |
| workerd | flat-max | `verifyReceipt` / endpoint | 96 / 103 MiB |

The review-fixed core (since G1b) refuses the flat-max receipt (`MALFORMED`, "signer
certificate not embedded") before it reads the payload: 84 ms through the
facade on the loaded machine, with linear memory growing from 2 MiB to
16.1 MiB. G1 read the whole payload first (about 0.8 s, 73.9 MiB of linear
memory, 176 MiB on Node and 161 MiB in workerd). Linear memory never
shrinks, so an instance keeps what it grew to. workerd run locally does
not enforce the 128 MB isolate limit, so a production Worker is not
measured, but the whole workerd process now peaks at 103 MiB, runtime
included (103 MiB is 108 MB), so the isolate itself stayed under 128 MB
here; how production counts it is not measured.

## Bun's WASI `random_get` bug (MIGRATION 4.5)

`docs/evidence/2026-09-26-security-substrate-bakeoff/wasm/bun-random-get.mjs`
rechecked on 2026-09-29:

| Bun | Result |
|---|---|
| 1.3.11 | still wrong: returns 16 instead of 0 and writes bytes across the whole 64 KiB memory (nonzero range 0 to 65535) |
| 1.3.14 | still wrong, same output |
| 1.4.0 | fixed: returns 0 and writes only [1000, 1016) |
| 1.4.2 (latest) | fixed, same output |

Fixed in Bun 1.4.0, so there is nothing left to report upstream. It never
affected this package, which does not use `node:wasi`: `aprv.wasm` imports
only `random-get`, answered from `crypto.getRandomValues`. The package's
runtime smoke passes on Bun 1.3.11 and 1.4.2.

## WebKit trap in `createVerifier` (node-browsers, 2026-09-29)

The first run of `node-browsers` on PR #185 (ci run 755, job
109444354501) failed on WebKit 26.0 (Playwright build 2215) and passed on
the re-run. Chromium 141 and Firefox 142 passed in the same job.

- **Where.** The page's first `createVerifier`, inside the instance's
  `init` (`engine.js` `freshInstance`). The module of that run matches
  G1c: the named `aprv_abi.wasm` whose stripped form is G1c's `aprv.wasm`
  byte for byte names the stack's frames, top first:
  `asn1_d2i_ex_primitive` (486), then OpenSSL's template recursion
  (`asn1_item_embed_d2i` 482, `asn1_template_noexp_d2i` 488,
  `asn1_template_ex_d2i` 485), `ASN1_item_ex_d2i` (481),
  `x509_name_ex_d2i` (4314), `ASN1_item_d2i` (484), `d2i_X509` (4354),
  `Certificate::from_der` (95), `TrustAnchor::from_der` (26), the
  `apple_roots` `OnceLock` initialiser (34, through the iterator at 97),
  and `verify@1.0.0#init` (5). So it trapped while OpenSSL decoded a name
  in one of the three Apple roots compiled into the module, the same bytes
  every instance decodes.
- **What it was not.** Not `random-get`: no import frame is on the stack,
  and `init` with the default roots draws no random bytes (the harness now
  logs every `getRandomValues` call to show it). Not a memory limit: an
  instance's linear memory is about 2 MiB at that point. Not a harness
  race: the page compiles each core module once, and every `Verifier` has
  its own instance.
- **What is not known.** The trap's message. The harness printed
  `String(e.stack)`, and WebKit's `stack` carries neither the error's name
  nor its message, so the log shows only frames. `asn1_d2i_ex_primitive`
  has no `unreachable`; its trapping instructions are memory accesses and
  one `call_indirect`, so the message would tell an out-of-bounds access
  from a bad indirect call.
- **Reproduction.** Not reproduced: 350 WebKit 26.0 page loads in this
  container (fresh browser per load, a shared browser, and three CPU-bound
  processes competing), 0 failures. A deterministic fault in the module
  would fail on every load, and on the other engines; it looks like a
  WebKit (JavaScriptCore) fault, timing-dependent, but that is unproven.
- **What changed.** `runtime-smoke/browser.mjs` now prints, on a failure,
  the error's name and message besides its stack, the size of every aprv
  linear memory the page created, every `getRandomValues` length, whether
  a second `createVerifier` in the same page works, and the page's crash,
  console and page-error events. `--repeat N` reloads the page N times per
  browser. The smoke's own failures now carry the result's message and
  cause. No change to the package: a trap at `createVerifier` still throws
  the engine's error, and the next `createVerifier` starts a new instance.
- **For the job.** Running WebKit with `--repeat 5`
  (`npm run runtime:browser -- --repeat 5 chromium firefox webkit`) makes
  a recurrence five times as likely to show up with the diagnostics above,
  at about 5 s per extra load. If it recurs, the message and memory sizes
  decide between a JavaScriptCore report upstream and a module fault.

## `decompress` alert (Socket, GHSA-mp2f-45pm-3cg9)

Socket flagged `decompress@4.2.1`: archive entries can be written outside
the target directory, and no patched release exists. It came in through
the lockfile as `@bytecodealliance/jco@1.35.0` →
`@bytecodealliance/componentize-js@0.22.0` →
`@bytecodealliance/weval@0.4.1` → `decompress@4.2.1`.

- **Not shipped.** jco is a devDependency. The package has no
  `dependencies`, `files` is `["dist", "licenses"]`, and
  `npm pack --dry-run` lists no path from jco, weval or decompress.
- **Not reached by our build.** weval's `getWeval()` downloads a weval
  release archive from GitHub and extracts it with decompress.
  componentize-js calls it only with `enableAot`, and jco loads
  componentize-js only for `jco componentize` (a dynamic import in
  `dist/cmd/componentize.js`). `scripts/build.mjs` runs `jco transpile` on
  a local component file. A module-load trace of that run showed no
  componentize-js, weval or decompress module loaded.
- **Fixed upstream.** weval 0.5 keeps the same `getWeval()` export and
  replaces decompress with `tar`, `fflate` and `@napi-rs/lzma`. It extracts
  only the entry whose basename is `weval`, into a path it builds itself,
  so an archive entry name cannot pick the destination. Until jco moved,
  `package.json` forced it with an `overrides` entry. jco 1.39.0 depends
  on componentize-js 0.23.0, which asks for weval `^0.5.0`, so the
  override is gone and the lock resolves weval 0.5.1 on its own.
  `npm ls decompress` is empty and `npm audit` reports 0 vulnerabilities.
  When the override went in, transpiling the G1d component gave
  byte-identical files before and after it, and `node scripts/g1.mjs` on
  G1d passed: 824/824 tests, 6,179/6,179 corpus rows identical, 0 traps.

If Socket still reports the old path from a cached scan, the alert can be
marked acceptable: dev-time tool, path unreachable from `jco transpile`,
nothing of it in the tarball.

## `minimatch` alert (Dependabot, GHSA-g3hv-75wg-m249)

`minimatch` before 11.0.1 lets a crafted glob pattern grow its
preprocessing quadratically (CPU and memory). It came in as
`@bytecodealliance/jco@1.39.0` → `@bytecodealliance/jco-std@0.9.0` →
`minimatch@10.2.6`, pinned exactly; jco 1.41.0 and jco-std 0.10.0, the
latest on 2026-11-03, pin the same version, and 10.x has no fix.

- **Not shipped.** jco is a devDependency, as above.
- **Not reached by our build.** jco-std uses it only in its WASI path
  implementation, which `jco transpile` does not load.
- **Override, removed once and back.** `package.json` overrode `minimatch`
  until jco-std 0.12.2 (2026-12-17) pinned 11.0.10 itself, and the
  override went on 2026-12-25. Five more advisories followed on 2026-12-30
  and 2026-12-31 (GHSA-2mvf-44v5-7m6v, GHSA-49wm-jrhm-7jr8,
  GHSA-69rp-mmxg-f33g, GHSA-p9q2-3w37-w9wr, GHSA-x3pc-7mcg-p4r2), all of
  which cover 11.0.10; the highest fix is 11.0.25. jco-std 0.12.3, the
  latest on 2026-12-31, still pins 11.0.10, so the override is back, at
  11.0.31.
- **Why 11.0.31.** minimatch's own advisories page has a sixth,
  GHSA-j45f-28x4-x885 (low, `<= 11.0.30`), which neither npm's endpoint
  nor OSV listed on 2026-12-31. GHSA-69rp-mmxg-f33g also covers
  `@isaacs/nonrecursive-glob-match` up to 1.1.10, and that package's page
  adds GHSA-5prq-qm3m-j776 (low, `< 1.1.13`); 11.0.31 asks for `^1.1.14`.
  11.0.31 was two days old and 1.1.14 three, under the security exception
  to the cooldown (SECURITY.md). The engines are 11.0.10's. The entry
  point is now the minified build of the same API, and `./raw` is new.
- **Checked.** `jco transpile` and `tsc` gave byte-identical
  `src/generated/` and `dist/` for the v0.14.0 component with and without
  the override, and `npm audit` reports 0 vulnerabilities (2026-12-31).

Remove the override when jco-std resolves `minimatch` 11.0.31 or later
and no advisory covers the resolved version. Read minimatch's advisories
page as well as npm's endpoint first.

## `tar` alert (Dependabot, 2026-12-01)

npm's advisory endpoint lists 18 advisories for `tar` 7.5.22, 17 of them
rated high, and all but one are fixed only in the 8.0 line: symlink
targets that leave the extraction directory (GHSA-mhqm-9wj8-w7r4,
GHSA-hqgx-p3r3-2cfg and others), PAX headers that two readers frame
differently (GHSA-qv2w-fc3h-pm27, GHSA-mpg7-vg3p-wc3m), and extraction
that deadlocks or runs out of memory (GHSA-98v3-7xjr-fg83, and
GHSA-7c32-79xj-j3jp, fixed in 8.0.2). It came in as
`@bytecodealliance/jco` → `componentize-js` → `weval@0.5.1` → `tar@^7.5.19`,
and weval 0.5.1 was the latest on 2026-12-02, so Dependabot's security
update could not apply (`security_update_not_possible`).

- **Not shipped.** jco is a devDependency, as above.
- **Not reached by our build.** weval unpacks its own download, and
  `jco transpile` loads neither weval nor tar (the module-load trace above).
- **Fixed upstream.** `package.json` overrode `tar`, last to 8.1.8, until
  weval 0.5.2 (2026-12-17), which unpacks with `@napi-rs/tar` and no
  longer depends on `tar`. weval was the only package in the lock that
  asked for it, so `npm ls tar` is empty. The override, its watcher entry
  and its test expectation went on 2026-12-25. npm's advisory endpoint and
  OSV list nothing for `@napi-rs/tar` 1.1.3.

`jco transpile` of the v0.14.0 component gave byte-identical
`src/generated/` with and without the two overrides (2026-12-25).

If an advisory needs an override here again, add its line to `OTHER_PINS`
and the fetchers in `tools/toolchain-watch.mjs` and to the pin list in
`tools/test/toolchain-watch.test.mjs`, and take all three out with it:
they read every pin and fail on a missing one.

The Cloudflare Worker example had the same shape: `wrangler` →
`miniflare` pinned `ws@8.21.0` exactly, which GHSA-37g9-w4hg-h9qr (fixed
in 8.23.0) covers, through miniflare 5.20261129.0-beta, so its
`package.json` overrode `ws`. miniflare 5.20261201.0-beta, which wrangler
4.171.0 resolves, pins `ws` 8.23.1 itself, and the override, its watcher
entry and its test expectation went on 2026-12-15. It came back on
2026-12-31, at 8.23.4: four advisories published on 2026-12-30 and
2026-12-31, all high (GHSA-rx28-c24h-x234 and GHSA-w7p6-25gg-jppr, fixed
in 8.23.2; GHSA-25qv-j4h4-x525 and GHSA-8862-65x6-997w, fixed in 8.23.4),
cover the 8.23.1 that miniflare 5.20261217.1 pins, which wrangler 4.177.0
resolves. Only miniflare asks for `ws`, so the override reaches that copy
alone: wrangler 4.177.0 also bundles `ws` 8.23.1 into its own
`wrangler-dist/cli.js`, which no override and no audit sees, and only a
wrangler release can move it. Neither copy is in the Worker that
`wrangler deploy` uploads. Remove the override when miniflare pins 8.23.4
or later. The `sharp` override stays: the same miniflare still pins
`sharp` 0.35.5.

## Phase 7

`node/certs`, `src/roots-data.ts` and `scripts/gen-roots.mjs` are gone:
Apple's three roots live only in the module, and the default config's
`roots` was already `null`. The tarball never carried them (`files` is
`dist` and `licenses`).

| Where | Change |
|---|---|
| `ci.yml` `node-roots-generated` | delete the job: there is no generator and no generated file left. |
| `one-implementation` | nothing: `node/src` has no allowlist entry and no hit. |
