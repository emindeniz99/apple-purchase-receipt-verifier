# Spike dependencies moved to current releases

**Question.** Can every dependency pinned in a spike manifest under
`docs/evidence/` move to its current release, and do the spikes still
build? The default branch carried Dependabot alerts on those pins, two of
them critical: `wasmtime = "=49.0.1"` in the `2026-09-26-aprv-server` and
`2026-09-27-wasm-execution-modes` spikes.

**Decision fed (owner, 2026-12-09).** Move every pin. Until then
`README.md` said nobody bumps a spike; it now says manifests follow
current releases and this file keeps what each spike measured.

## Rule

- The newest stable release published before 2026-12-02T21:00Z, the
  seven-day cooldown.
- One exception, for releases that fix an advisory: `wasmtime` 51.0.1
  (RUSTSEC-2026-0633 to 0648) and `serde_json` 1.0.157 (RUSTSEC-2026-0649
  and 0650). Both are newer than the cutoff.
- Each requirement kept its form: an exact pin stays exact, a range moves
  its floor.
- Path dependencies into this repository did not move. Lockfiles stay
  out, as before.

The **Measured** column below is the version a spike's note reports
results for. The **Now** column is what its manifest names after this
change. To rerun a spike as it was measured, put the Measured versions
back.

## Results

73 dependencies moved in 43 manifests across 19 spikes. Each changed
manifest that takes a comment points here on its first line.

Code changed only where a move broke it:

- `2026-09-25-rust-core-spikes/jni/src/lib.rs`: ported to the jni 0.22
  API (`EnvUnowned::with_env_no_catch`, `try_to_string`, `throw_new`).
  Each native returns and throws what it did before.
- Script paths that name a jar version: the Endive 1.3.0 jars in five
  `wasm-speed` and three `endive.sh` scripts, jna 5.19.1 and
  kotlin-stdlib 2.5.0 in `java-bakeoff/diplomat/run.sh` and
  `enterprise/tomcat/buildwar.sh`, the `wasmtime/50.0.1` package folder
  in `2026-09-26-dotnet-wasmtime/scripts/build.sh`, and `diplomat-tool`
  0.17.0 in `diplomat/run.sh`, which has to match the diplomat crate.

Not moved:

- `wasmi_v1 =1.1.0`: the spike compares Wasmi 1.x with 2.x, and 1.1.0 is
  the newest 1.x.
- `der` 0.7 and `x509-cert` 0.2: `cms` 0.2.3 is the newest stable `cms`
  and needs them.
- `foreign-types` 0.3: `openssl` 0.10.82 still uses it.
- `wit-bindgen =0.63.0`: 0.64.0 came out inside the cooldown.
- Comments, labels and package descriptions that state the measured
  versions ("Wasmtime 49.0.1", "Endive 1.1.0", "wasmkit 0.4.0") are left
  as they were, since they describe the measurement.

**Built here** says what this machine could check: `cargo check` on
the x86_64 host with Rust 1.99.1, Maven, npm 11 and the .NET SDK. It had
no Swift toolchain, no wasm targets and only Go 1.24. Wasmi 2.0.0 was
yanked, so the old `wasmi =2.0.0` pin would no longer resolve; the move
to 2.0.5 is what lets that spike build. The Go modules needed Go 1.25
before the move and need 1.26 now, because `golang.org/x/sys` v0.48.0
and later declare it.

The 2026-09-25 Rust crates that link the core (the java-bakeoff, jni,
neutral-surface, sidecar, uniffi, wasi-go and wasm spikes) call an API
that `rust/` no longer has (`ReceiptVerifier`, `JwsVerifier`,
`apple_receipt_roots`), so none of them built before the move either.
For diplomat, flapigen, uniffi and wasm, the old versions give the same
errors as the new ones.

### 2026-09-25-rust-core-spikes

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `chicory/pom.xml` | org.apache.maven.plugins:maven-dependency-plugin | `3.8.1` | `3.11.0` | built |
| `enterprise/spring-boot/boot-jni/pom.xml` | org.springframework.boot:spring-boot-starter-parent | `3.5.16` | `4.2.0` | not built: needs the spike's own binding jar |
| `enterprise/spring-boot/boot-jni/pom.xml` | tomcat.version (org.apache.tomcat.embed:tomcat-embed-*) | `10.1.58` | `11.0.29` | not built: needs the spike's own binding jar |
| `enterprise/spring-boot/boot-uniffi/pom.xml` | org.springframework.boot:spring-boot-starter-parent | `3.5.16` | `4.2.0` | not built: needs the spike's own binding jar |
| `enterprise/spring-boot/boot-uniffi/pom.xml` | tomcat.version (org.apache.tomcat.embed:tomcat-embed-*) | `10.1.58` | `11.0.29` | not built: needs the spike's own binding jar |
| `enterprise/spring-boot/boot-uniffi/pom.xml` | net.java.dev.jna:jna | `5.17.0` | `5.19.1` | not built: needs the spike's own binding jar |
| `enterprise/spring-boot/boot-uniffi/pom.xml` | org.jetbrains.kotlin:kotlin-stdlib | `2.2.20` | `2.5.0` | not built: needs the spike's own binding jar |
| `java-bakeoff/diplomat/java/pom.xml` | kotlin.version (org.jetbrains.kotlin:kotlin-stdlib, kotlin-maven-plugin) | `2.2.20` | `2.5.0` | not built: needs the generated Kotlin bindings |
| `java-bakeoff/diplomat/java/pom.xml` | net.java.dev.jna:jna | `5.17.0` | `5.19.1` | not built: needs the generated Kotlin bindings |
| `java-bakeoff/diplomat/java/pom.xml` | org.apache.maven.plugins:maven-compiler-plugin | `3.14.0` | `3.16.0` | not built: needs the generated Kotlin bindings |
| `java-bakeoff/diplomat/java/pom.xml` | org.apache.maven.plugins:maven-dependency-plugin | `3.8.1` | `3.11.0` | not built: needs the generated Kotlin bindings |
| `java-bakeoff/diplomat/rust/Cargo.toml` | diplomat | `=0.16.1` | `=0.17.0` | not built: calls the 2026-09-25 core API, gone from rust/ |
| `java-bakeoff/diplomat/rust/Cargo.toml` | diplomat-runtime | `=0.16.0` | `=0.16.1` | not built: calls the 2026-09-25 core API, gone from rust/ |
| `java-bakeoff/flapigen/Cargo.toml` | flapigen [build-dependencies] | `=0.11.2` | `=0.12.4` | not built: calls the 2026-09-25 core API, gone from rust/ |
| `java-bakeoff/flapigen/Cargo.toml` | bindgen [build-dependencies] | `0.72.1` | `0.73.2` | not built: calls the 2026-09-25 core API, gone from rust/ |
| `javadoc-screenshot/package.json` | playwright-core | `^1.63.0` | `^1.65.2` | resolves (npm 11) |
| `jni/Cargo.toml` | jni | `0.21` | `0.22` | code ported to jni 0.22; checked against a stand-in for the old core API |
| `jvm/pom.xml` | kotlin.version (org.jetbrains.kotlin:kotlin-stdlib, kotlin-maven-plugin) | `2.2.20` | `2.5.0` | not built: needs the generated Kotlin bindings |
| `jvm/pom.xml` | net.java.dev.jna:jna | `5.17.0` | `5.19.1` | not built: needs the generated Kotlin bindings |
| `jvm/pom.xml` | org.apache.maven.plugins:maven-dependency-plugin | `3.8.1` | `3.11.0` | not built: needs the generated Kotlin bindings |
| `neutral-surface/adapter/Cargo.toml` | uniffi | `=0.32.2` | `=0.33.0` | not built: a file the manifest names is missing, and the old core API |
| `uniffi/Cargo.toml` | uniffi | `=0.32.2` | `=0.33.0` | not built: calls the 2026-09-25 core API, gone from rust/ |
| `wasm/Cargo.toml` | wasm-bindgen | `=0.2.129` | `=0.2.130` | not built: wasm32 target missing, and the old core API |
| `wasm/workerd/package.json` | workerd | `^1.20260903.1` | `^1.20261201.1` | resolves (npm 11) |

### 2026-09-26-aprv-server

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `server/Cargo.toml` | wasmtime | `=49.0.1` | `=51.0.1` | checked |
| `server/Cargo.toml` | getrandom | `0.3` | `0.4` | checked |
| `server/Cargo.toml` | sha2 | `0.10` | `0.11` | checked |

### 2026-09-26-dotnet-wasmtime

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `AprvWasm/AprvWasm.csproj` | Wasmtime | `48.0.2` | `50.0.1` | built (.NET SDK 11.0.100) |
| `AprvWasm/AprvWasm.csproj` | System.Text.Json (netstandard2.0 only) | `8.0.5` | `11.0.0` | built (.NET SDK 11.0.100) |

### 2026-09-26-endive-build-time-jvm

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `lib/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.1.0` | `1.3.0` | built |
| `trap/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.1.0` | `1.3.0` | built |

### 2026-09-26-openssl-asn1-payload

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `probe/Cargo.toml` | der | `=0.8.2` | `=0.8.3` | checked |
| `probe/Cargo.toml` | rasn | `=0.28.15` | `=0.30.0` | checked |

### 2026-09-26-python-wasmtime

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `facade/pyproject.toml` | wasmtime | `==49.0.0` | `==51.0.0` | resolves (pip download); not run |
| `facade/pyproject.toml` | setuptools (build-system requires) | `>=69` | `>=84.2.1` | resolves (pip download); not run |

### 2026-09-26-security-substrate-bakeoff

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `probe-rustcrypto/Cargo.toml` | base64 | `0.22` | `0.23` | checked |
| `security-openssl/Cargo.toml` | openssl | `=0.10.81` | `=0.10.82` | checked |
| `security-openssl/Cargo.toml` | openssl-sys | `=0.9.117` | `=0.9.118` | checked |
| `wasm/wazero/go.mod` | golang.org/x/sys // indirect | `v0.44.0` | `v0.51.0` | not built: needs Go 1.26 |
| `wasm/wazero/go.mod` | go directive | `1.25.0` | `1.26.0` | not built: needs Go 1.26 |

### 2026-09-26-swift-wasmkit

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `AprvWasm/Package.swift` | WasmKit (exact) | `0.4.0` | `0.5.0` | not built: no Swift toolchain |

### 2026-09-26-wasm-abi-v1

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `endive/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.1.0` | `1.3.0` | built |

### 2026-09-26-wasm-architecture-bakeoff

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `wazero/go.mod` | golang.org/x/sys // indirect | `v0.44.0` | `v0.51.0` | not built: needs Go 1.26 |
| `wazero/go.mod` | go directive | `1.25.0` | `1.26.0` | not built: needs Go 1.26 |

### 2026-09-27-python-runtime-final

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `wasmi-capi/Cargo.toml` | wasmi_c_api (package wasmi_c_api_impl) | `=2.0.0` | `=2.0.5` | checked |
| `wasmi-cdylib/Cargo.toml` | wasmi | `=2.0.0` | `=2.0.5` | checked |
| `wasmi-cdylib/Cargo.toml` | getrandom | `0.3` | `0.4` | checked |

### 2026-09-27-wasm-execution-modes

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `wasmi-host/Cargo.toml` | wasmi_v2 (package wasmi) | `=2.0.0` | `=2.0.5` | checked; v2-unstable needs nightly |
| `wasmi-host/Cargo.toml` | wasmtime | `=49.0.1` | `=51.0.1` | checked; v2-unstable needs nightly |
| `wasmi-host/Cargo.toml` | getrandom | `0.3` | `0.4` | checked; v2-unstable needs nightly |

### 2026-09-29-canonical-abi-final

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `hosts/endive/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.1.0` | `1.3.0` | built |
| `hosts/wasmkit/Package.swift` | WasmKit (exact) | `0.4.0` | `0.5.0` | not built: no Swift toolchain |
| `hosts/wasmtime-rs/Cargo.toml` | wasmtime | `=49.0.4` | `=51.0.1` | checked |
| `hosts/wasmtime-rs/Cargo.toml` | getrandom | `0.3` | `0.4` | checked |
| `hosts/wasmtime-rs/Cargo.toml` | base64 | `0.22` | `0.23` | checked |
| `hosts/wazero/go.mod` | golang.org/x/sys // indirect | `v0.44.0` | `v0.51.0` | not built: needs Go 1.26 |
| `hosts/wazero/go.mod` | go directive | `1.25.0` | `1.26.0` | not built: needs Go 1.26 |

### 2026-09-29-canonical-abi-spike

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `hosts/endive/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.1.0` | `1.3.0` | built |
| `hosts/wazero/go.mod` | golang.org/x/sys // indirect | `v0.44.0` | `v0.51.0` | not built: needs Go 1.26 |
| `hosts/wazero/go.mod` | go directive | `1.25.0` | `1.26.0` | not built: needs Go 1.26 |

### 2026-10-01-json-serde

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `cost/Cargo.toml` | serde_json | `=1.0.151` | `=1.0.157` | checked |

### 2026-10-01-pacific-tz-crates

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `diff/Cargo.toml` | jiff | `=0.2.37` | `=1.1.0` | checked |
| `diff/Cargo.toml` | tzdb_data | `=0.2.5` | `=0.2.6` | checked |
| `sizes/jiff-posix/Cargo.toml` | jiff | `=0.2.37` | `=1.1.0` | checked (host target only) |
| `sizes/jiff-static/Cargo.toml` | jiff | `=0.2.37` | `=1.1.0` | checked (host target only) |
| `sizes/jiff-tzif/Cargo.toml` | jiff | `=0.2.37` | `=1.1.0` | checked (host target only) |
| `sizes/tzdb-data/Cargo.toml` | tzdb_data | `=0.2.5` | `=0.2.6` | checked (host target only) |

### 2026-10-05-java-bc-round3

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `corediff/go.mod` | golang.org/x/sys // indirect | `v0.47.0` | `v0.51.0` | not built: needs Go 1.26 |
| `corediff/go.mod` | go directive | `1.25.0` | `1.26.0` | not built: needs Go 1.26 |

### 2026-10-06-verifyreceipt-two-signerinfos

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `core/go.mod` | golang.org/x/sys // indirect | `v0.47.0` | `v0.51.0` | not built: needs Go 1.26 |
| `core/go.mod` | go directive | `1.25.0` | `1.26.0` | not built: needs Go 1.26 |

### 2026-11-02-abi-0.2-enum-lift

| Manifest | Dependency | Measured | Now | Built here |
|---|---|---|---|---|
| `real/wazero/go.mod` | golang.org/x/sys // indirect | `v0.44.0` | `v0.51.0` | not built: needs Go 1.26 |
| `real/wazero/go.mod` | go directive | `1.25.0` | `1.26.0` | not built: needs Go 1.26 |
## Later moves

Moves after this note, one row each. **Measured** above still names what
each spike reports results for.

The 2026-12-22 moves to the `wasmtime` crate 51.0.2 and the NuGet
`Wasmtime` 50.0.5 came inside the seven-day cooldown: both fix
RUSTSEC-2026-0691, RUSTSEC-2026-0692 and RUSTSEC-2026-0693, published
2026-12-17, and a release that fixes an advisory waits 12 hours. The PyPI
`wasmtime` (51.0.0) and the `wasmtime` gem (50.0.0) had no release
carrying those fixes on 2026-12-22, so their pins stay.

| Date | Spike | Manifest | Dependency | From | To | Built here |
|---|---|---|---|---|---|---|
| 2026-12-15 | 2026-09-26-dotnet-wasmtime | `AprvWasm/AprvWasm.csproj` | System.Text.Json (netstandard2.0 only) | `11.0.0` | `11.0.1` | built (.NET SDK 11.0.101) |
| 2026-12-18 | 2026-09-25-rust-core-spikes | `enterprise/spring-boot/boot-jni/pom.xml` | tomcat.version (org.apache.tomcat.embed:tomcat-embed-*) | `11.0.29` | `11.0.30` | not built: needs the spike's own binding jar |
| 2026-12-18 | 2026-09-25-rust-core-spikes | `enterprise/spring-boot/boot-uniffi/pom.xml` | tomcat.version (org.apache.tomcat.embed:tomcat-embed-*) | `11.0.29` | `11.0.30` | not built: needs the spike's own binding jar |
| 2026-12-18 | 2026-09-25-rust-core-spikes | `javadoc-screenshot/package.json` | playwright-core | `^1.65.2` | `^1.66.0` | resolves (npm 10) |
| 2026-12-18 | 2026-09-25-rust-core-spikes | `wasm/workerd/package.json` | workerd | `^1.20261201.1` | `^1.20261209.1` | resolves (npm 10) |
| 2026-12-18 | 2026-09-26-endive-build-time-jvm | `lib/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.3.0` | `1.3.1` | built (the repository's aprv.wasm as the module) |
| 2026-12-18 | 2026-09-26-endive-build-time-jvm | `trap/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.3.0` | `1.3.1` | built (trap.wat assembled with wabt) |
| 2026-12-18 | 2026-09-26-ruby-wasmtime | `gem/aprv_wasm_spike.gemspec` | wasmtime gem (exact; missed on 2026-12-09) | `= 48.0.1` | `= 50.0.0` | not run: the gem exists on RubyGems (2026-10-28) and is what `ruby/` requires |
| 2026-12-18 | 2026-09-26-swift-wasmkit | `AprvWasm/Package.swift` | WasmKit (exact) | `0.5.0` | `0.5.1` | not built: no Swift toolchain |
| 2026-12-18 | 2026-09-26-wasm-abi-v1 | `endive/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.3.0` | `1.3.1` | built (the repository's aprv.wasm as the module) |
| 2026-12-18 | 2026-09-26-wasm-abi-v1 | `scripts/endive.sh` | Endive jar paths (run.endive:runtime, wasm) | `1.3.0` | `1.3.1` | not run |
| 2026-12-18 | 2026-09-26-wasm-speed | `scripts/bench.sh` | Endive jar paths (run.endive:runtime, wasm) | `1.3.0` | `1.3.1` | not run |
| 2026-12-18 | 2026-09-26-wasm-speed | `scripts/endive-parity.sh` | Endive jar paths (run.endive:runtime, wasm) | `1.3.0` | `1.3.1` | not run |
| 2026-12-18 | 2026-09-26-wasm-speed | `scripts/nistp-endive.sh` | Endive jar paths (run.endive:runtime, wasm) | `1.3.0` | `1.3.1` | not run |
| 2026-12-18 | 2026-09-26-wasm-speed | `scripts/scale.sh` | Endive jar paths (run.endive:runtime, wasm) | `1.3.0` | `1.3.1` | not run |
| 2026-12-18 | 2026-09-29-canonical-abi-final | `hosts/endive/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.3.0` | `1.3.1` | built (the repository's aprv.wasm as the module) |
| 2026-12-18 | 2026-09-29-canonical-abi-final | `hosts/wasmkit/Package.swift` | WasmKit (exact) | `0.5.0` | `0.5.1` | not built: no Swift toolchain |
| 2026-12-18 | 2026-09-29-canonical-abi-final | `scripts/endive.sh` | Endive jar paths (run.endive:runtime, wasm) | `1.3.0` | `1.3.1` | not run |
| 2026-12-18 | 2026-09-29-canonical-abi-spike | `hosts/endive/pom.xml` | endive.version (run.endive:runtime, endive-compiler-maven-plugin) | `1.3.0` | `1.3.1` | built (the repository's aprv.wasm as the module) |
| 2026-12-18 | 2026-09-29-canonical-abi-spike | `scripts/endive.sh` | Endive jar paths (run.endive:runtime, wasm) | `1.3.0` | `1.3.1` | not run |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `diff/Cargo.toml` | chrono | `=0.4.45` | `=0.4.46` | checked |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `diff/Cargo.toml` | jiff | `=1.1.0` | `=1.1.1` | checked |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `diff/Cargo.toml` | time-tz | `=2.0.0` | `=4.1.1` | checked |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/chrono-tz-filtered-config/Cargo.toml` | chrono | `=0.4.45` | `=0.4.46` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/chrono-tz-filtered-dyn/Cargo.toml` | chrono | `=0.4.45` | `=0.4.46` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/chrono-tz-filtered/Cargo.toml` | chrono | `=0.4.45` | `=0.4.46` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/chrono-tz-full-dyn/Cargo.toml` | chrono | `=0.4.45` | `=0.4.46` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/chrono-tz-full/Cargo.toml` | chrono | `=0.4.45` | `=0.4.46` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/jiff-posix/Cargo.toml` | jiff | `=1.1.0` | `=1.1.1` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/jiff-static/Cargo.toml` | jiff | `=1.1.0` | `=1.1.1` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/jiff-tzif/Cargo.toml` | jiff | `=1.1.0` | `=1.1.1` | checked (host target only) |
| 2026-12-18 | 2026-10-01-pacific-tz-crates | `sizes/time-tz/Cargo.toml` | time-tz | `=2.0.0` | `=4.1.1` | checked (host target only) |
| 2026-12-22 | 2026-09-25-rust-core-spikes | `java-bakeoff/jni/Cargo.toml` | jni (floor) | `0.22.4` | `0.22.5` | not built: calls the 2026-09-25 core API, gone from rust/ |
| 2026-12-22 | 2026-09-25-rust-core-spikes | `wasm/workerd/package.json` | workerd | `^1.20261209.1` | `^1.20261214.1` | resolves (npm 10) |
| 2026-12-22 | 2026-09-26-aprv-server | `server/Cargo.toml` | wasmtime | `=51.0.1` | `=51.0.2` | checked (default features with the repository's aprv.wasm embedded, and without default features) |
| 2026-12-22 | 2026-09-26-dotnet-wasmtime | `AprvWasm/AprvWasm.csproj` | Wasmtime | `50.0.1` | `50.0.5` | built (.NET SDK 11.0.101, the repository's aprv.wasm as the resource); not run |
| 2026-12-22 | 2026-09-26-dotnet-wasmtime | `scripts/build.sh` | Wasmtime package folder (`wasmtime/50.0.1`) | `50.0.1` | `50.0.5` | not run |
| 2026-12-22 | 2026-09-27-python-runtime-final | `wasmi-capi/Cargo.toml` | wasmi_c_api (package wasmi_c_api_impl) | `=2.0.5` | `=2.0.6` | checked |
| 2026-12-22 | 2026-09-27-python-runtime-final | `wasmi-cdylib/Cargo.toml` | wasmi | `=2.0.5` | `=2.0.6` | checked |
| 2026-12-22 | 2026-09-27-wasm-execution-modes | `wasmi-host/Cargo.toml` | wasmi_v2 (package wasmi) | `=2.0.5` | `=2.0.6` | checked with each stable v2 feature; v2-unstable needs nightly |
| 2026-12-22 | 2026-09-27-wasm-execution-modes | `wasmi-host/Cargo.toml` | wasmtime | `=51.0.1` | `=51.0.2` | checked with the `wt` feature |
| 2026-12-22 | 2026-09-29-canonical-abi-final | `hosts/wasmtime-rs/Cargo.toml` | wasmtime | `=51.0.1` | `=51.0.2` | checked with `compile,component`, with `component` and with no features |
| 2026-12-22 | 2026-10-01-pacific-tz-crates | `diff/Cargo.toml` | tzdb_data | `=0.2.6` | `=0.2.7` | checked, with a stand-in for `data/America_Los_Angeles.tzif`, which the repository does not carry |
| 2026-12-22 | 2026-10-01-pacific-tz-crates | `sizes/tzdb-data/Cargo.toml` | tzdb_data | `=0.2.6` | `=0.2.7` | checked (host target only) |
| 2026-12-22 | 2026-11-02-abi-0.2-enum-lift | `toy/Cargo.toml` | wit-bindgen | `=0.63.0` | `=0.64.1` | built and run (rustc 1.100.1, both profiles): `toy/run.mjs` prints the lines `toy/results.txt` records, as 0.63.0 rebuilt here does |

## Where this stops holding

These are the versions of 2026-12-09. The next advisory against one of
them raises an alert again; the weekly maintenance round moves them as it
moves the rest of the repository's pins.
