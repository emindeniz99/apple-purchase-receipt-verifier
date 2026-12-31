#!/bin/sh
# Downloads and unpacks every toolchain this bake-off used into
# $SCRATCH/tools, checking each against the sha256 recorded on first
# download (2026-09-26, moved versions 2026-12-25 and 2026-12-31; the GitHub releases publish no checksums, so these
# are trust-on-first-use except Firefox, which matches Mozilla's
# SHA256SUMS). Writes $SCRATCH/env.sh with the paths the other scripts use.
#   SCRATCH=... scripts/fetch-tools.sh
set -eu
: "${SCRATCH:?}"
DL="$SCRATCH/dl"; T="$SCRATCH/tools"; mkdir -p "$DL" "$T/bin"
get() { # url sha256 [name]
  f="$DL/${3:-$(basename "$1")}"
  [ -f "$f" ] || curl -fsSL -o "$f" "$1"
  echo "$2  $f" | sha256sum -c - >/dev/null
}
GH=https://github.com
get $GH/bytecodealliance/wasm-tools/releases/download/v1.264.0/wasm-tools-1.264.0-x86_64-linux.tar.gz cd8f0476b2cf39b5ea938b1617cfd26b288323049ba623db111b49da718fd4a1
get $GH/bytecodealliance/wasmtime/releases/download/v52.0.1/wasmtime-v52.0.1-x86_64-linux.tar.xz d9ba28a44c5eef07c6ca9290264433087895a601aef48ba7ea37d92922fdca9b
get $GH/bytecodealliance/wasmtime/releases/download/v52.0.1/wasi_snapshot_preview1.reactor.wasm 9032d5cc47f31ddeeba5bea0ec40586e2757ff80a04c3e4f6deca95f7b93d57f
get $GH/bytecodealliance/wit-bindgen/releases/download/v0.64.1/wit-bindgen-0.64.1-x86_64-linux.tar.gz 89a947e25c2d5916e58c5d26a9e5c1e075844c5002644b1c37cf81be62a2558f
get $GH/WebAssembly/binaryen/releases/download/version_134.a/binaryen-version_134.a-x86_64-linux.tar.gz 1d36402f83ccef82f7d53ed5cc4a1f55b73b4e9e141e469397cdcdc33d46f6dd
get $GH/WebAssembly/wabt/releases/download/1.0.42/wabt-1.0.42-linux-x64.tar.gz 84895407a6bbb80e918f33b16b2fb2206021c150b6bc9ff6f761263a745ab131
get $GH/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/wasi-sdk-35.0-x86_64-linux.tar.gz 92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72
# Emscripten 7.0.5: the release hash from emsdk's emscripten-releases-tags.json
# (raw.githubusercontent.com/emscripten-core/emsdk/main/...), fetched the way emsdk does.
get https://storage.googleapis.com/webassembly/emscripten-releases-builds/linux/0c579737e35d4ae5609d3984dbda51ac113f7dff/wasm-binaries.tar.xz \
  7f9040402eddaa48a673ba1d4268a83b3271222fe6534d7d579f8607e715ebd0 emscripten-7.0.5-wasm-binaries.tar.xz
get https://ftp.mozilla.org/pub/firefox/releases/162.0.2/linux-x86_64/en-US/firefox-162.0.2.tar.xz 3d49013a713e8b3d17782bfc691fc1990f8a29b95c6548b6916b9c7a15106a31
cd "$T"
for f in wasm-tools-1.264.0-x86_64-linux.tar.gz wit-bindgen-0.64.1-x86_64-linux.tar.gz binaryen-version_134.a-x86_64-linux.tar.gz \
         wabt-1.0.42-linux-x64.tar.gz wasi-sdk-35.0-x86_64-linux.tar.gz; do tar xzf "$DL/$f"; done
tar xJf "$DL/wasmtime-v52.0.1-x86_64-linux.tar.xz"; tar xJf "$DL/firefox-162.0.2.tar.xz"
mkdir -p emsdk-7.0.5 && tar -C emsdk-7.0.5 -xJf "$DL/emscripten-7.0.5-wasm-binaries.tar.xz"
ln -sf "$T/wasm-tools-1.264.0-x86_64-linux/wasm-tools" "$T/wasmtime-v52.0.1-x86_64-linux/wasmtime" \
       "$T/wit-bindgen-0.64.1-x86_64-linux/wit-bindgen" "$T/bin/"
for t in wasm-objdump wasm2wat wat2wasm wasm-strip; do ln -sf "$T/wabt-1.0.42/bin/$t" "$T/bin/"; done
for t in wasm-opt wasm-merge wasm-metadce; do ln -sf "$T/binaryen-version_134.a/bin/$t" "$T/bin/"; done
ln -sfn "$T/wasi-sdk-35.0-x86_64-linux" "$SCRATCH/wasi-sdk-35.0-x86_64-linux"   # path the previous bake-off's scripts use
E="$T/emsdk-7.0.5/install"
printf "LLVM_ROOT = '%s/bin'\nBINARYEN_ROOT = '%s'\nNODE_JS = '%s'\nCACHE = '%s/emcache'\n" "$E" "$E" "$(command -v node)" "$T" > "$T/emscripten.config"
# npm tools (versions pinned): workerd + wrangler, jco + preview2-shim
mkdir -p "$SCRATCH/wd" "$SCRATCH/jco"
(cd "$SCRATCH/wd" && npm init -y >/dev/null && npm install --no-audit --no-fund workerd@1.20261223.1 wrangler@4.177.0 >/dev/null)
(cd "$SCRATCH/jco" && npm init -y >/dev/null && npm install --no-audit --no-fund @bytecodealliance/jco@1.44.0 @bytecodealliance/preview2-shim@0.32.4 >/dev/null)
python3 -m venv "$SCRATCH/pyvenv" && "$SCRATCH/pyvenv/bin/pip" install -q wasmtime==51.0.0
cat > "$SCRATCH/env.sh" <<ENV
export SCRATCH=$SCRATCH
export WASI_SDK=$T/wasi-sdk-35.0-x86_64-linux
export EM_CONFIG=$T/emscripten.config
export EMSDK_DIR=$E
export WORKERD=$SCRATCH/wd/node_modules/.bin/workerd
export WRANGLER=$SCRATCH/wd/node_modules/.bin/wrangler
export FIREFOX=$T/firefox/firefox
export PATH=$T/bin:$E/emscripten:\$PATH
ENV
echo "tools ready; source $SCRATCH/env.sh (and set REPO, CORPORA, PLAYWRIGHT_MODULE)"
