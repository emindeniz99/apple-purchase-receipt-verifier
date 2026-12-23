// init of the core module with the default roots and the lists named on the command line.
//   node coreapple.mjs <aprv.wasm> <list>...
import { readFileSync } from 'node:fs';
import { getRandomValues } from 'node:crypto';
const IFACE = 'aprv:verifier/verify@0.2.0#';
const [, , wasm, ...lists] = process.argv;
const module = new WebAssembly.Module(readFileSync(wasm));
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
const config = new TextEncoder().encode(JSON.stringify({ revocation_lists: lists.map((l) => readFileSync(l).toString('base64')) }));
const ptr = self.cabi_realloc(0, 0, 1, config.length) >>> 0;
new Uint8Array(self.memory.buffer, ptr, config.length).set(config);
const ret = self[IFACE + 'init'](ptr | 0, config.length) >>> 0;
const v = new DataView(self.memory.buffer);
const answer = JSON.parse(new TextDecoder().decode(new Uint8Array(self.memory.buffer, v.getUint32(ret, true), v.getUint32(ret + 4, true)).slice()));
console.log(answer.ok
  ? `builds; revocationValidUntil ${answer.revocation_valid_until_ms === null ? 'null' : new Date(answer.revocation_valid_until_ms).toISOString()}; urls ${JSON.stringify(answer.revocation_urls)}`
  : `refused (${answer.message})`);
