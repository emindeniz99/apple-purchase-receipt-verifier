// Linear-memory sizes of a fresh core module around init and one verify-receipt call (hand-rolled canonical ABI).
import { readFileSync } from 'node:fs';
import { getRandomValues } from 'node:crypto';
const IFACE = 'aprv:verifier/verify@0.2.0#';
const MiB = 1024 * 1024;
const module = new WebAssembly.Module(readFileSync(process.argv[2]));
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
  const atStart = self.memory.buffer.byteLength;
  if (typeof self._initialize === 'function') self._initialize();
  const lowerBytes = (a) => { const ptr = self.cabi_realloc(0, 0, 1, a.length) >>> 0; new Uint8Array(self.memory.buffer, ptr, a.length).set(a); return [ptr | 0, a.length]; };
  const lift = (fn, retptr) => { retptr >>>= 0; const v = new DataView(self.memory.buffer); const ptr = v.getUint32(retptr, true), len = v.getUint32(retptr + 4, true);
    const text = new TextDecoder().decode(new Uint8Array(self.memory.buffer, ptr, len).slice()); self[`cabi_post_${IFACE}${fn}`](retptr | 0); return text; };
  return { atStart, size: () => self.memory.buffer.byteLength,
    init: (config) => lift('init', self[IFACE + 'init'](...lowerBytes(config))),
    verifyReceipt: (now, input) => lift('verify-receipt', self[IFACE + 'verify-receipt'](now, ...lowerBytes(input))) };
}
const enc = new TextEncoder();
for (const n of [3145729, 4 * MiB]) {
  const g = fresh();
  const afterStart = g.size();
  const answer = g.init(enc.encode('{}'));
  const afterInit = g.size();
  const out = g.verifyReceipt(BigInt(Date.now()), enc.encode('A'.repeat(n)));
  const afterCall = g.size();
  const f = (b) => (b / MiB).toFixed(4);
  console.log(`input ${n}: instantiated ${f(g.atStart)}, after _initialize ${f(afterStart)}, after init ${f(afterInit)} (+${f(afterInit - afterStart)}), after the call ${f(afterCall)} (+${f(afterCall - afterInit)} MiB = ${(afterCall - afterInit) / 65536} pages); ${out.slice(0, 48)}`);
  if (n !== 3145729) console.log(`  init answered: ${answer.slice(0, 120)}`);
}
