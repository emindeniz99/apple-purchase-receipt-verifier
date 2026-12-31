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
| 2026-12-25 | 2026-09-25-rust-core-spikes | `enterprise/spring-boot/boot-jni/pom.xml` | org.springframework.boot:spring-boot-starter-parent | `4.2.0` | `4.2.1` | not built: needs the spike's own binding jar; the pom validates with the new parent (Maven) |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `enterprise/spring-boot/boot-uniffi/pom.xml` | org.springframework.boot:spring-boot-starter-parent | `4.2.0` | `4.2.1` | not built: needs the spike's own binding jar; the pom validates with the new parent (Maven) |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `enterprise/tomcat-jna-5.19.1/buildwar.sh` | kotlin-stdlib jar path (missed on 2026-12-09) | `2.2.20` | `2.5.0` | not run |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `javadoc-screenshot/package.json` | playwright-core | `^1.66.0` | `^1.66.1` | resolves (npm 10) |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `wasm/workerd/package.json` | workerd | `^1.20261214.1` | `^1.20261216.1` | resolves (npm 10) |
| 2026-12-25 | 2026-09-26-aprv-server | `docker/Dockerfile` | rust base image (`-slim-trixie`) | `1.98.1` | `1.100.1` | not built: no Docker daemon; the tag exists on Docker Hub |
| 2026-12-25 | 2026-09-26-security-substrate-bakeoff | `scripts/build-libs.sh` | LibreSSL (tarball and SHA-256) | `4.3.2` | `4.4.1` | built (x86_64 Linux, gcc); `security-openssl/` checked against it |
| 2026-12-25 | 2026-09-26-security-substrate-bakeoff | `scripts/build-wasm-libs.sh` | LibreSSL (tarball and SHA-256) | `4.3.2` | `4.4.1` | not run |
| 2026-12-25 | 2026-09-26-security-substrate-bakeoff | `scripts/all-variants.sh`, `scripts/build-variant.sh` | LibreSSL install path | `4.3.2` | `4.4.1` | not run |
| 2026-12-25 | 2026-09-26-substrate-followup | `scripts/npm-pack.sh` | LibreSSL tarball path and notice | `4.3.2` | `4.4.1` | not run |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `component/guest/Cargo.toml.in` | wit-bindgen (missed on 2026-12-09) | `=0.62.0` | `=0.64.1` | checked for wasm32-wasip1 against the v0.6.0 core, both worlds |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/build-emscripten.sh`, `scripts/native-baseline.sh` | LibreSSL (SHA-256 and paths) | `4.3.2` | `4.4.1` | not run |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | Wasmtime CLI and WASI preview 1 adapter | `49.0.1` | `51.0.2` | the script ran to the end (download, SHA-256, unpack) |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | wit-bindgen CLI | `0.62.0` | `0.64.1` | the script ran to the end (download, SHA-256, unpack) |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | binaryen | `version_132` | `version_134.a` | the script ran to the end (download, SHA-256, unpack) |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | wabt | `1.0.37` | `1.0.42` | the script ran to the end (download, SHA-256, unpack) |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | Emscripten | `6.0.10` | `7.0.5` | the script ran to the end (download, SHA-256, unpack); no module built with this major |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | Firefox | `156.0.1` | `162.0.1` | the script ran to the end (download, SHA-256, unpack) |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | workerd (npm) | `1.20260926.1` | `1.20261216.1` | installed (npm 10); not run |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | wrangler (npm) | `4.141.0` | `4.176.0` | installed (npm 10); not run |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | @bytecodealliance/jco (npm) | `1.35.0` | `1.43.0` | installed (npm 10); transpiles the canonical ABI guests (rows below) |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | @bytecodealliance/preview2-shim (npm) | `0.26.0` | `0.32.2` | installed (npm 10); supplied the WASI imports of the Node check in the canonical-abi-final row |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | wasmtime (PyPI) | `==49.0.0` | `==51.0.0` | installed (pip); not run |
| 2026-12-25 | 2026-09-27-python-runtime-final | `scripts/arm64-native.sh` | Rust toolchain it installs | `1.98.1` | `1.100.1` | not run: needs an ARM64 machine |
| 2026-12-25 | 2026-09-27-python-runtime-options | `scripts/env.sh` | WAMR | `2.4.5` | `2.4.6` | tag and `wamrc` asset exist; not built here |
| 2026-12-25 | 2026-09-27-python-runtime-options | `scripts/run.sh` | Wasmtime CLI path from the bake-off's `fetch-tools.sh` | `49.0.1` | `51.0.2` | not run |
| 2026-12-25 | 2026-09-27-wasm-execution-modes | `scripts/env.sh` | WAMR | `2.4.5` | `2.4.6` | `wamr-host/` built with the classic and the fast interpreter; the JIT rows not built |
| 2026-12-25 | 2026-09-29-canonical-abi-final | `guest/Cargo.toml.in` | wit-bindgen (missed on 2026-12-09) | `=0.62.0` | `=0.64.1` | built for wasm32-wasip1 against the v0.6.0 core (Rust 1.100.1); wasm-tools 1.259.0 still turns the result into a component |
| 2026-12-25 | 2026-09-29-canonical-abi-final | `scripts/jco.sh` | @bytecodealliance/jco (npm) | `1.35.0` | `1.43.0` | transpiles that guest with the script's options; on Node 22 the result verifies the public G5 receipt; `run-calls.mjs` not run |
| 2026-12-25 | 2026-09-29-canonical-abi-spike | `guest/Cargo.toml.in` | wit-bindgen (missed on 2026-12-09) | `=0.62.0` | `=0.64.1` | built for wasm32-wasip1 against the v0.6.0 core (Rust 1.100.1) |
| 2026-12-25 | 2026-09-29-canonical-abi-spike | `scripts/jco.sh` | @bytecodealliance/jco (npm) | `1.35.0` | `1.43.0` | transpiles this guest with the script's options, `--minify` included; `run-calls.mjs` not run |
| 2026-12-25 | 2026-10-06-graalvm21-utf8-length | `runner-probe-round1.yml`, `-round2.yml`, `-round3.yml` | actions/setup-java | `v6.0.1` | `v6.3.0` | not run: a parked workflow |
| 2026-12-25 | 2026-10-13-openj9-derset-jit | `runj.sh`, `README.md` | junit-platform-launcher jar path (follows `java/pom.xml`) | `1.14.4` | `1.14.5` | not run |
| 2026-12-25 | 2026-10-31-core-coverage-mutants | `install-tools.sh` | cargo-llvm-cov | `0.9.1` | `0.9.4` | installed with Rust 1.100.1; no coverage run |
| 2026-12-25 | 2026-10-31-core-coverage-mutants | `install-tools.sh`, `coverage.sh` | Rust toolchain (follows `rust/rust-toolchain.toml`) | `1.99.1` | `1.100.1` | cargo-llvm-cov built with it; cargo-mutants not |
| 2026-12-25 | 2026-10-31-cross-build-spike | `spike-cross-build.yml` | actions/setup-node | `v7.1.0` | `v7.2.0` | not run: a parked workflow |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `java-bakeoff/diplomat/rust/Cargo.toml` | diplomat | `=0.17.0` | `=0.18.1` | not built: calls the 2026-09-25 core API, gone from rust/ |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `java-bakeoff/diplomat/rust/Cargo.toml` | diplomat-runtime | `=0.16.1` | `=0.16.3` | not built, as the row above; 0.16.3 asks for diplomat 0.18.1 or later |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `java-bakeoff/diplomat/run.sh` | diplomat-tool | `0.17.0` | `0.18.0` | installed (Rust 1.100.1); writes the same 20 Kotlin files from the spike's `lib.rs` as 0.17.0; the Maven build and the bench not run |
| 2026-12-25 | 2026-09-25-rust-core-spikes | `wasm/workerd/package.json` | workerd | `^1.20261216.1` | `^1.20261217.1` | resolves (npm 10); not run |
| 2026-12-25 | 2026-09-26-dotnet-wasmtime | `AprvWasm/AprvWasm.csproj` | Wasmtime | `50.0.5` | `51.0.2` | built with `Tool/`, which takes it from here (.NET SDK 11.0.101, the repository's aprv.wasm as the resource); not run |
| 2026-12-25 | 2026-09-26-dotnet-wasmtime | `scripts/build.sh` | Wasmtime package folder (`wasmtime/50.0.5`) | `50.0.5` | `51.0.2` | not run |
| 2026-12-25 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | workerd (npm) | `1.20261216.1` | `1.20261217.1` | installed beside wrangler 4.176.0 (npm 10), which keeps its own 1.20261216.1; the binary prints its version, no worker run |
| 2026-12-31 | 2026-09-26-aprv-server | `server/Cargo.toml` | wasmtime | `=51.0.2` | `=52.0.1` | checked (default features with the repository's aprv.wasm embedded, and without default features) |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | Wasmtime CLI and WASI preview 1 adapter | `51.0.2` | `52.0.1` | the script ran to the end (download, SHA-256, unpack); wasm-tools 1.259.0 makes a component with the adapter from the canonical-abi-final guest built without `wasi-none.c` |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | Firefox | `162.0.1` | `162.0.2` | the script ran to the end (download, SHA-256, unpack); prints its version, no page loaded |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | wrangler (npm) | `4.176.0` | `4.177.0` | installed (npm 10); prints its version, no worker run |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | @bytecodealliance/jco (npm) | `1.43.0` | `1.44.0` | installed (npm 10); transpiles the canonical ABI guests (rows below) |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | @bytecodealliance/preview2-shim (npm) | `0.32.2` | `0.32.4` | installed (npm 10); supplies the WASI imports of the component in the Wasmtime row above, which verifies the public G5 receipt on Node 22 |
| 2026-12-31 | 2026-09-27-python-runtime-options | `scripts/run.sh`, `README.md` | Wasmtime CLI path from the bake-off's `fetch-tools.sh` | `51.0.2` | `52.0.1` | not run; the CLI compiles the repository's aprv.wasm for the script's six targets with Cranelift and Winch, and wasmtime-py refuses its output (below) |
| 2026-12-31 | 2026-09-27-wasm-execution-modes | `wasmi-host/Cargo.toml` | wasmtime | `=51.0.2` | `=52.0.1` | checked with the `wt` feature |
| 2026-12-31 | 2026-09-29-canonical-abi-final | `hosts/wasmtime-rs/Cargo.toml` | wasmtime | `=51.0.2` | `=52.0.1` | checked with `component` and with no features; built with `compile,component`, and its `tests` mode prints what 51.0.2 prints here, one failure included (below) |
| 2026-12-31 | 2026-09-29-canonical-abi-final | `scripts/jco.sh` | @bytecodealliance/jco (npm) | `1.43.0` | `1.44.0` | transpiles the guest with the script's options; `run-calls.mjs tests` on Node 22 prints the lines `results/tests-jco.txt` records for Node; Deno, Bun and the corpus not run |
| 2026-12-31 | 2026-09-29-canonical-abi-spike | `scripts/jco.sh` | @bytecodealliance/jco (npm) | `1.43.0` | `1.44.0` | transpiles this guest with the script's options, `--minify` included; `run-calls.mjs tests` runs to the end on Node 22 for both outputs; the corpus not run |
| 2026-12-31 | 2026-09-25-rust-core-spikes | `wasm/workerd/package.json` | workerd | `^1.20261217.1` | `^1.20261223.1` | resolves (npm 10); not run |
| 2026-12-31 | 2026-09-26-openssl-asn1-payload | `scripts/inspect.sh` (comment) | wasm-tools | `1.259.0` | `1.264.0` | not run |
| 2026-12-31 | 2026-09-26-openssl-cms-everywhere | `scripts/inspect.sh` (comment) | wasm-tools | `1.259.0` | `1.264.0` | not run |
| 2026-12-31 | 2026-09-26-openssl-cms-everywhere | `scripts/npm.sh` (the notice it writes) | wasi-sdk | `34` | `35` | not run |
| 2026-12-31 | 2026-09-26-security-substrate-bakeoff | `scripts/build-wasm-libs.sh`, `README.md` | wasi-sdk (tarball and SHA-256) | `34.0` | `35.0` | `openssl` builds 4.0.2; `libressl` stops at the missing `syslog.h`, one of the errors `results/wasm-build.txt` records; the `wasi-sdk` step not run |
| 2026-12-31 | 2026-09-26-wasm-abi-v1 | `README.md` | wasi-sdk | `34.0` | `35.0` | `scripts/build.sh` builds the module, with the two `aprv` imports and no WASI import; its hash differs (below) |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | workerd (npm) | `1.20261217.1` | `1.20261223.1` | installed beside wrangler 4.177.0 (npm 10), which keeps its own 1.20261217.1; the binary prints its version, no worker run |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | wasi-sdk | `34.0` | `35.0` | the script ran to the end (download, SHA-256, unpack) |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/fetch-tools.sh` | wasm-tools | `1.259.0` | `1.264.0` | the script ran to the end (download, SHA-256, unpack) |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/build-wasip1.sh`, `-wasip2.sh`, `-wasip3.sh` (comments) | wasi-sdk | `34` | `35` | built: Route C with OpenSSL and with AWS-LC, no WASI import in either, and the AWS-LC components for WASI 0.2 and 0.3; none of them run |
| 2026-12-31 | 2026-09-26-wasm-architecture-bakeoff | `scripts/imports.sh`, `scripts/sizes.sh` (labels), `py/features.py` (comment) | wasm-tools | `1.259.0` | `1.264.0` | `features.py` run on the canonical-abi-final and ABI v1 modules; the two scripts not run |
| 2026-12-31 | 2026-09-26-wasm-speed | `README.md`, `scripts/facts.sh` (label) | wasi-sdk | `34.0` | `35.0` | not run |
| 2026-12-31 | 2026-09-26-wasm-speed | `scripts/env.sh` (comment) | wasm-tools | `1.259.0` | `1.264.0` | not run |
| 2026-12-31 | 2026-09-27-python-runtime-final | `scripts/versions.sh` | wasm-tools path from the bake-off's `fetch-tools.sh` | `1.259.0` | `1.264.0` | the path exists after `fetch-tools.sh`; the script not run |
| 2026-12-31 | 2026-09-29-canonical-abi-final | `scripts/env.sh`, `build.sh`, `versions.sh`, `README.md` | wasi-sdk | `34.0` | `35.0` | `build.sh` builds the core module and wasm-tools 1.264.0 makes the component; `jco.sh tests node` prints the lines `results/tests-jco.txt` records for Node; the corpus and the other hosts not run |
| 2026-12-31 | 2026-09-29-canonical-abi-spike | `scripts/env.sh`, `build.sh`, `README.md` | wasi-sdk | `34.0` | `35.0` | `build.sh v1 cabi checked` builds the three modules and both components; `jco.sh tests` prints the lines `results/tests-jco.txt` records, timings aside; the corpus and the other hosts not run |
| 2026-12-31 | 2026-10-31-cross-build-spike | `tools/cross/requirements.txt` | ziglang (PyPI) | `0.17.0` | `0.17.1` | built with cargo-zigbuild, row below |
| 2026-12-31 | 2026-10-31-cross-build-spike | `tools/cross/requirements.txt` | cargo-zigbuild (PyPI) | `0.24.0` | `0.25.1` | `tools/cross/build.sh` for aarch64-unknown-linux-musl, x86_64-pc-windows-gnu and aarch64-apple-darwin (below) |
| 2026-12-31 | 2026-10-31-cross-build-spike | `tools/cross/requirements.txt` | cargo-xwin (PyPI) | `0.23.1` | `0.25.0` | `tools/cross/build.sh` for x86_64-pc-windows-msvc: the server and its tests; the C ABI fails, as it does with 0.23.1 (below) |

The 2026-12-25 round took releases published before 2026-12-18T08:30Z and
covers the tools that scripts download, too. The guests were built with
the v0.6.0 core's pure-Rust code, not the OpenSSL tree their spikes patch
together.

A second pass the same day took the last seven rows of the table: NuGet
`Wasmtime` 51.0.2, the three diplomat crates and workerd 1.20261217.1,
published on 2026-12-18 and 2026-12-19. This pass took releases at five
days old instead of seven, which the owner accepted on 2026-12-25; workerd
had just passed seven. `Wasmtime` is pinned in one of the .NET spikes; the
others take it from a project or a package they reference.

Both passes ran on Ubuntu 24.04.5 x86_64 with gcc 13.3.0, Rust 1.100.1,
Maven 3.9.11 on OpenJDK 21.0.13.1, Node 22.24.0 with npm 10.9.9, pip 24.0,
wasm-tools 1.259.0 and the .NET SDK 11.0.101.

Both passes left these alone:

- wasi-sdk 34 and wasm-tools 1.259.0, because they were to move with the
  pins of the released module. Those pins had moved already, wasm-tools on
  2026-12-09 and wasi-sdk on 2026-12-22, so the spikes were behind; they
  followed on 2026-12-31.
- The OpenSSL tarballs. The spikes build 4.0.2, a version their variant
  names and install paths carry; the released module has 4.0.4.
- Rust 1.98.1 in the `env.sh` files. They select the shared toolchain
  `2026-09-26-substrate-followup/scripts/rust198.sh` installs, and that
  script asks whether 1.98.1 works.
- Versions a script reads facts about, and platformdirs 4.12.0, the floor
  its spike tests.
- Jars and Tomcat folders the reader supplies, and the commands in README
  files, which name what was measured. A README changed only where it
  describes a script that moved.

The variant name `libressl432` and the version labels scripts print stay
as measured, so a rerun's output names the old version there.

The 2026-12-31 round took releases published before 2026-12-24T15:50Z, a
seven-day cooldown again. No source file had to change in its first pass.
One pin waits: `wasm-bindgen` stays at 0.2.130 because 0.2.131 came out on
2026-12-24T21:22Z. Every other spike pin was already at the newest release
past the cooldown, moved in the second pass below, or is one that stays
put: the list above still applies, as do the pins under "Not moved", and
`openssl`, `openssl-sys` and `wit-bindgen` were left out of this round.

The first pass ran on Ubuntu 24.04.5 x86_64 with gcc 13.3.0, Rust 1.100.1,
wasi-sdk 34, wasm-tools 1.259.0, Node 22.24.0 with npm 10.9.9 and Python
3.13.18. The guests were built from the v0.6.0 core's pure-Rust code with
the bake-off's `clock-seam.patch`, not with `build.sh`: that needs the
OpenSSL tree, and its `crt1-reactor.o` link argument is a duplicate symbol
under Rust 1.100.1 (the script selects 1.98.1). The `tests` modes read two
calls, the public G5 receipt and the shared sandbox transaction, taken from
`fixtures/`.

Two checks do not pass, and neither did with the earlier pins:

- The last step of `run.sh cross` in `2026-09-27-python-runtime-options`
  loads the CLI's `.cwasm` in wasmtime-py. PyPI's newest `wasmtime`, 51.0.0,
  refuses a module from the 52.0.1 CLI, and it refuses one from 51.0.1 and
  51.0.2 as well (`unknown shared setting "enable_licm"`), so this step has
  not worked since the 2026-12-25 move. A Cranelift module from the 51.0.0
  CLI loads. This was tried with a one-function module, not the script. The
  spike measured the 49.0.1 CLI with wasmtime-py 49.0.0, which worked.
- In `hosts/wasmtime-rs` the check "random-get answering the wrong length
  traps" fails with this guest on 51.0.2 and on 52.0.1. The guest never
  asks for random bytes, because the OpenSSL code that does is not in it.

A second pass on 2026-12-31 took the last 16 rows of the table: workerd
1.20261223.1 (published 2026-12-24T19:39Z, seven days old by then),
wasi-sdk 35.0 (2026-12-11) and wasm-tools 1.264.0 (2026-12-02). Both
archives hash to the SHA-256 in `tools/wasm-toolchain.sh`. Labels that name
wasi-sdk or wasm-tools moved with them; the other labels stay as measured.

One source file changed. wasi-sdk 35's wasi-libc references `poll_oneoff`,
so `2026-09-26-wasm-architecture-bakeoff/c/wasi-none.c` defines it as a
trap, as `rust/bindings/abi/wasi-none.c` has done since 2026-12-22. Without
it the module imports `wasi_snapshot_preview1`, and `wasm-tools component
new` refuses it.

This pass ran the spikes' own build scripts, OpenSSL 4.0.2 included, on the
v0.6.0 `rust/` with this folder's scripts. It used Rust 1.98.1 as the
scripts select, where the reactor start file links, and a nightly of
2026-12-30 for WASI 0.3. `canonical-abi-final/scripts/build.sh` asks for a
`guest/Cargo.lock`, which the repository does not carry; the one
`canonical-abi-spike/scripts/build.sh` writes served for both. The jco
checks read the same two calls as in the first pass.

The ABI v1 module no longer comes out as `b14e14b2…`, the hash that
`build.sh` in `2026-09-26-aprv-server` and `2026-09-27-static-musl-server`
and `arm64-native.sh` in `2026-09-27-python-runtime-final` insist on. It
did not with wasi-sdk 34 either (tried here with the other pins of today):
the `openssl` crate moved on 2026-12-09, and the module records build
paths. Those three scripts need the measured module.

A second pass that day moved the cross linkers, which every round before
had left alone: 0.17.0 of ziglang is yanked on PyPI ("partial upload due to
hitting a PyPI limit"). `ninja` stays at 1.13.2, its newest. The pass took
releases published before 2026-12-24T20:00Z and built the current tree
(Rust 1.101.0, Wasmtime 52.0.1) with two jobs, on the machine above with
Clang and LLD 18.1.3. One `precompile.sh` run wrote the four `.ccwasm`
files. Everything `build.sh` builds came out for the three zig targets.
`inspect.sh` reads the same headers as the spike recorded: the macOS
minimum of 11.0, the signature, the stack reserve and the linked libraries.
The arm64 musl server ran under QEMU 8.2.2 and passed all 575 expressible
cases through the CLI and over HTTP. For HTTP, `cases.py` had to open a new
connection per request, because the emulated run outlasts the server's 30 s
keep-alive: `2026-12-09-spike-dependency-move/cases-reconnect.patch`,
applied to a copy and run as `python3 rust/server/scripts/cases.py --aprv
<wrapper> --mode http`, where `<wrapper>` is a script that runs
`exec <qemu-aarch64-static> <aprv-aarch64-unknown-linux-musl> "$@"`. The
patched copy was deleted after the run; the patch is a reconstruction, made
with the same two `sed` edits, and passes the same 575 cases over HTTP on a
native x86_64 server. Nothing ran on macOS or Windows, and whether Apple's
linker now takes the zig-built `.dylib`, which it refused in the spike, was
not checked.

cargo-xwin fetched the MSVC CRT and Windows SDK in 16 m 3 s and built the
server and its tests. The C ABI still does not build for MSVC. The error is
a new one, `Directory given with --prefix MUST be absolute` from OpenSSL's
`Configure VC-WIN64A` under a Unix perl, and cargo-xwin 0.23.1 gives the
same one on this tree.

`tools/toolchain-watch.mjs` now reports newer releases of these four pins.

## Where this stops holding

These are the versions of 2026-12-09. The next advisory against one of
them raises an alert again; the weekly maintenance round moves them as it
moves the rest of the repository's pins.
