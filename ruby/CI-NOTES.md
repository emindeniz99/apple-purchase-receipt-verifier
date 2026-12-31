# CI needs of the Ruby gem (the wasmtime host)

For the integrator: lane D owns `.github/`, so nothing here is applied yet.
Every job keeps its current name. Job names below are the ones in
`.github/workflows/ci.yml` today.

The gem now has one runtime dependency, `wasmtime` (>= 50.0.0). Every job
that loads the library needs it, so none of them can run without installing
the bundle any more. `ruby/Gemfile.lock`, `gemfiles/tools/Gemfile.lock` and
`gemfiles/fuzz/Gemfile.lock` are committed with `wasmtime` in them, prebuilt
platform gems included, so `BUNDLE_FROZEN=true` works on every runner below.
No job needs a Rust toolchain: the prebuilt native gem is picked.

## Jobs

### `ruby` (Ruby 3.3, 3.4, 4.0 on ubuntu-latest)

- `ruby/setup-ruby` with `bundler-cache: true`, `working-directory: ruby`,
  and `BUNDLE_FROZEN: "true"` in the job env. It was `bundler-cache: false`,
  because nothing needed installing.
- Replace the OpenSSL version print with
  `bundle exec ruby -e 'require "wasmtime"; puts Wasmtime::VERSION'`.
- `bundle exec rake test`. This runs every conformance case and asserts
  every id ran, the facade, wire and ABI tests, and the thread test. It takes
  about a minute, most of it the module compile (once per process) and the
  2,000-call memory test.
- Add a step on the 3.3 leg only: `bundle exec ruby -Ilib bench/threads.rb
  --assert`. It prints verifications per second at 1, 2 and 4 threads and
  fails unless four threads reach 1.5x one thread on both rows, best of three
  trials (the second and third run only when the first misses; checked only
  when 4 CPUs are usable; ubuntu-latest has 4). The threshold was 2.0x with
  one trial until PR #187's `ruby (3.3)` job failed it on noise: 4 threads
  reached 1.94x on the JWS row and 2.19x on the G5 row, and 2 threads 2.03x
  on the JWS row, on a hosted runner whose 4 vCPUs are shared. A free 4-core
  machine gives 3.3x to 4.1x and a module run with the GVL held (`gvl: true`)
  gives 0.94x to 1.06x, so 1.5x still fails a held GVL and no longer
  depends on all four cores being free. With three of four cores kept busy
  locally the ratios were 1.58x and 2.14x.
- Delete the `ruby script/gen_roots.rb && git diff --exit-code
  lib/apple_purchase_receipt_verifier/roots_data.rb` step: Phase 7 removed
  `roots_data.rb`, `ruby/certs` and the generator together (below).
- The conformance test expects every case of `fixtures/cases.json` to pass
  (384 of 384, checked at G1d: `aprv.wasm` sha256 `4e9d2d85...c9dd`). It needs the module
  in place (see "The module").

### `ruby-gem` (Ruby 3.3 and 4.0)

- Same `bundler-cache: true` and frozen bundle, and a step before the tests
  that copies the module into place (see "The module").
- Keeps `APRV_PACKAGING=1 bundle exec rake test TEST=test/packaging_test.rb`.
  The test builds the gem, installs it into an empty `GEM_HOME` outside the
  checkout (this fetches `wasmtime` from rubygems.org, so the runner needs
  network), asserts that RubyGems installed a platform gem
  (`wasmtime-<version>-x86_64-linux`) and not the source gem, and runs
  `script/consumer_smoke.rb` against the installed gem.

### `ruby-macos` (macos-latest, Ruby 3.4)

- Same `bundler-cache: true`, then `bundle exec rake test`. It gets the
  `arm64-darwin` native gem. Print `Wasmtime::VERSION` instead of the OpenSSL
  version. Add `bundle exec ruby -Ilib bench/threads.rb` (no `--assert`, the
  numbers are for the log).

### `ruby-tools` (lint, types)

- No change to the commands: `rubocop`, `rake rbs`, `steep check` all pass
  with the new `sig/`. `gemfiles/tools/Gemfile` now lists `wasmtime`, so the
  existing `ruby -Ilib -e 'load "bench/bench.rb"'` step still loads the
  library under that bundle.

### `ruby-fuzz`

- Now four targets, not six (`parse_der` and `parse_cms` went with the readers
  they fuzzed). `./run.sh all 60` needs no change; the comment above the job
  that says six should say four. `gemfiles/fuzz/Gemfile` lists `wasmtime`.
- Ran here under ruzzy 0.8.0 with clang 18, 12 to 20 s per target, no finding.

### `smoke-rubygems` and `post-publish-smoke.yml`

- `gem install --local` cannot resolve the `wasmtime` dependency: drop
  `--local` (or install `wasmtime` first). The smoke still installs into a
  scratch `GEM_HOME` outside the checkout.
- `.github/smoke/rubygems-smoke.rb` asserted
  `APRV::Config.defaults.roots.size == 3` when this was written. That no
  longer holds: `Config.new.roots` is empty (`Config.defaults` went in
  0.8), because Apple's three roots are compiled
  into the module. Replace the assertion with a check that `wasmtime` is a
  platform gem, for example
  `abort unless Gem.loaded_specs.fetch("wasmtime").platform != "ruby"`.
  The rest of the smoke (a genuine receipt verifies, a flipped signature bit
  is `INVALID_SIGNATURE`) is unchanged and holds with the real module.

### Other files that mention the gem

- `dependabot.yml`: the `/ruby` bundler entry now also sees `wasmtime`. The
  gem tracks Wasmtime majors, so a dependabot PR that raises its floor changes
  the runtime under the module; treat it like the Python and .NET runtime
  bumps.
- `release-please-config.json`: `ruby/lib/apple_purchase_receipt_verifier/
  version.rb` stays the only Ruby version file. No new version constant.

## The module

`lib/apple_purchase_receipt_verifier/aprv.wasm` is **not tracked**: it is in
`ruby/.gitignore`, and every job that loads the library or builds the gem
must copy the release build there first. `gem build` packs whatever is
there; the release job refuses to publish a gem without the module, and the
gemspec itself does not check, so that tools which only read the spec
(Dependabot) still load it in a plain checkout. A missing file at runtime is
an error naming where it belongs, never a skip. The library reads no environment
variable, so nothing in a caller's environment can swap the module; only the
test suite and `bench/corpus.rb` accept `APRV_WASM`, to run a copy kept
elsewhere, and a test fails if anything under `lib/` mentions `ENV`.
`aprv.wasm.sha256` (`sha256sum` format) is tracked and is the pin for the
module in either place: the gem checks the module against it before it
compiles it, so update it together with the module. The `wasm-copies` job
compares the module's hash with the release build's.

## Phase 7

`ruby/certs`, `lib/apple_purchase_receipt_verifier/roots_data.rb` and
`script/gen_roots.rb` are gone, with the `rake roots` task and their
RuboCop and Steep exclusions. Nothing loaded them since the wasm host
landed: `Config.new.roots` is empty and the module's compiled-in
roots apply. `packaging_test.rb` still refuses any `certs/` or
`roots_data` path in the gem.

| Where | Change |
|---|---|
| `ci.yml` `ruby` job | delete the drift step (`ruby script/gen_roots.rb && git diff --exit-code lib/apple_purchase_receipt_verifier/roots_data.rb`). |
| `release.yml` `publish-rubygems` want list | nothing further: it already lists only the entry points, `aprv.wasm`, its pin and `licenses/NOTICE`. |
| `one-implementation` | nothing: `ruby/lib` has no allowlist entry and no hit. |


## Bundler (2026-12-31)

The three lock files name Bundler 4.1.4 under `BUNDLED WITH`, and
`ruby/setup-ruby` installs the version it finds there. Bundler 4 needs Ruby
3.2, below the 3.3 floor. The locks carry its `CHECKSUMS` section
(`bundle lock --add-checksums`), so an install stops when a gem does not match
its entry. Dependabot's source has a Bundler 4 helper for such a lock,
although its page of supported ecosystems still lists v2 only. It keeps the
`BUNDLED WITH` version it finds, so a newer Bundler is a change by hand, in
all three locks together: `bundle update --bundler=<version>`. The gem is
built by RubyGems and ships no lock file, so its users see none of this.

## Wasmtime advisories (2026-12-31)

The newest `wasmtime` gem is 50.0.0 (2026-10-28), which embeds the crates of
Wasmtime 50.0.0. OSV files Wasmtime's advisories against the Rust crates, so
no scanner reports them for the gem. Asked by crate, OSV lists 29 for
`wasmtime` 50.0.0 and 2 for `wasmtime-wasi` 50.0.0, which the gem also
contains. None is reachable through this gem.

What the answers rest on:

- An attacker controls the bytes of a receipt or a JWS. They enter linear
  memory as data; the only code compiled is `aprv.wasm`, checked against its
  SHA-256 first.
- `runtime.rb` calls `Wasmtime::Engine.new` with no options, which is
  Wasmtime's default configuration: Cranelift, traps by signal, no fuel, no
  epochs and a 512 KiB Wasm stack. The gem uses no component or WASI, and
  the `wasmtime` gem makes no async call and sets no call hook.
- The module (`281c1803...42b4`) has one import, `random-get`, 69 function
  types over numbers, one `funcref` table and one 32-bit memory. It has no
  GC, `ref.*`, table, atomic or SIMD instruction.

| Advisory (RUSTSEC-2026-) | What it needs | Here |
|---|---|---|
| -0420, -0566, -0571, -0587 | WASI | not reachable: the module imports no WASI, and nothing here sets it up |
| -0424, -0572, -0633, -0635, -0641, -0643, -0644, -0646, -0647, -0648 | a component | not reachable: `aprv.wasm` runs as a core module, called by hand |
| -0422, -0423, -0568, -0640 | GC types or references | not reachable: the module and this gem use none |
| -0567 | a build without the `threads` feature, and atomic instructions | not reachable: the gem builds with it, and the module has no atomics |
| -0569 | a host function called from outside Wasm that uses `get_module_export` | not reachable: only the module calls `random-get`, and the `wasmtime` gem uses `get_export` |
| -0570 | a build without the `gc` feature | not reachable: the gem builds with it |
| -0573 | a heap that may not move, with a reservation that is not a multiple of the page size | not reachable: the defaults are movable and 4 GiB |
| -0634 | a function that spills more than 2^23 values to its stack frame (64 MiB) | not reachable: the largest frame is 1,328 bytes on x86-64 and 960 on aarch64 |
| -0636 | a call hook that fails during `table.grow` | not reachable: no hook, and no `table.grow` in the module |
| -0637 | a function or module near 2 GiB of machine code | not reachable: the module compiles to 5.3 MiB on x86-64 and 4.9 MiB on aarch64 |
| -0638 | fuel metering | not reachable: fuel is off |
| -0639 | a hostile module with a precise clock, reading memory through a mispredicted `memory.copy` or `memory.fill` | not reachable: the module is ours and has no clock. The missing guard is in our compiled code (below) |
| -0642 | a host function that calls back into Wasm on another stack | not reachable: `random_get` calls `cabi_realloc` on the thread and stack it was called on. Releasing the GVL does not move the call to another thread |
| -0691 | a component on an async fiber, with a raised stack limit | not reachable: no component, no fiber, default limit |
| -0692 | the Winch compiler | not reachable: the gem contains Winch, but the default is Cranelift |
| -0693 | GC references on the stack, and the `Store` handed to another thread | not reachable: neither happens |

The answers hold for every native gem, x86-64 and aarch64 on Linux, macOS
and Windows: none depends on the platform.

On -0639, the advisory speaks of explicit bounds checks, which are not the
default. The source of 50.0.0 checks bulk memory operations that way in
every configuration, and the module has 814 `memory.copy` and 264
`memory.fill`. So the guard is missing here too, and what keeps the bug out
of reach is that nobody can supply the instructions that would use it.

Any of these would reopen the question: `strategy: :winch`, fuel, the
component API, WASI, or passing the `Caller` of `random-get` to another
thread.

When rubygems.org has a fixed release, take it after the 12-hour wait for
security fixes: 50.0.5, 51.0.2, 52.0.1 or later (50.0.4, 51.0.1 and 52.0.0
still have -0691 to -0693). Move `Gemfile.lock`, `gemfiles/tools/Gemfile.lock`
and `gemfiles/fuzz/Gemfile.lock` together, run the suite, and ask OSV about
the `wasmtime` and `wasmtime-wasi` crates at the new version, not about the
gem. The lower bound in the gemspec can stay while nothing here is
reachable. Until then, ask OSV again whenever a new Wasmtime advisory
appears.
