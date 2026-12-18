// Hands each list to the core module's init with the test root and issuer, then verifies the test JWS.
//   node corelists.mjs <aprv.wasm> <dir> <list.der>...
import { readFileSync } from 'node:fs';
import { getRandomValues } from 'node:crypto';
const IFACE = 'aprv:verifier/verify@0.2.0#';
const [, , wasm, dir, ...lists] = process.argv;
const module = new WebAssembly.Module(readFileSync(wasm));
function fresh() {
  const imports = {}; let self;
  for (const imp of WebAssembly.Module.imports(module)) {
    imports[imp.module] ??= {};
    imports[imp.module][imp.name] = (len, retptr) => {
      const n = len >>> 0; const bytes = new Uint8Array(n); getRandomValues(bytes);
      const ptr = self.cabi_realloc(0, 0, 1, n) >>> 0;
      new Uint8Array(self.memory.buffer, ptr, n).set(bytes);
      const v = new DataView(self.memory.buffer); v.setUint32(retptr >>> 0, ptr, true); v.setUint32((retptr >>> 0) + 4, n, true);
    };
  }
  self = new WebAssembly.Instance(module, imports).exports;
  if (typeof self._initialize === 'function') self._initialize();
  const lower = (a) => { const ptr = self.cabi_realloc(0, 0, 1, a.length) >>> 0; new Uint8Array(self.memory.buffer, ptr, a.length).set(a); return [ptr | 0, a.length]; };
  const lift = (fn, retptr) => { retptr >>>= 0; const v = new DataView(self.memory.buffer); const ptr = v.getUint32(retptr, true), len = v.getUint32(retptr + 4, true);
    const text = new TextDecoder().decode(new Uint8Array(self.memory.buffer, ptr, len).slice()); self[`cabi_post_${IFACE}${fn}`](retptr | 0); return text; };
  return { init: (c) => lift('init', self[IFACE + 'init'](...lower(c))),
    verifySignedData: (now, input) => lift('verify-signed-data', self[IFACE + 'verify-signed-data'](now, ...lower(input))) };
}
const b64 = (name) => readFileSync(`${dir}/${name}`).toString('base64');
const jws = new TextEncoder().encode(readFileSync(`${dir}/jws.jws`, 'ascii').trim());
const now = BigInt(Date.parse('2026-11-05T00:00:00Z'));
for (const list of lists) {
  const g = fresh();
  const config = { roots: [b64('root.der')], revocation_issuers: [b64('intermediate.der')], revocation_lists: [b64(list)] };
  const answer = JSON.parse(g.init(new TextEncoder().encode(JSON.stringify(config))));
  if (!answer.ok) { console.log(`${list}: refused (${answer.message})`); continue; }
  const result = JSON.parse(g.verifySignedData(now, jws));
  const until = answer.revocation_valid_until_ms === null ? 'null' : new Date(answer.revocation_valid_until_ms).toISOString();
  console.log(`${list}: builds; revocationValidUntil ${until}; the JWS: ${result.verified ? 'ok' : result.reason}`);
}
