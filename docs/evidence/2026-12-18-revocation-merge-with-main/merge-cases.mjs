// Three-way merge of fixtures/cases.json at entry granularity, keeping each side's text byte for byte.
import fs from 'node:fs';
const [,, S, out] = process.argv;
const read = n => fs.readFileSync(`${S}/cases.${n}.json`, 'utf8');
function split(text) {
  const lines = text.split('\n');
  const iFix = lines.indexOf('  "fixtures": {');
  const iFixEnd = lines.indexOf('  },', iFix);
  const iCases = lines.indexOf('  "cases": [');
  const iCasesEnd = lines.lastIndexOf('  ]');
  if (iFix < 0 || iFixEnd < 0 || iCases !== iFixEnd + 1 || iCasesEnd < 0) throw new Error('shape');
  const head = lines.slice(0, iFix + 1);
  const tail = lines.slice(iCasesEnd);
  const entries = (from, to, isStart) => {
    const res = []; let cur = null;
    for (let i = from; i < to; i++) {
      const l = lines[i];
      if (cur === null) { if (!isStart(l)) throw new Error(`unexpected line ${i + 1}: ${l}`); cur = [l]; if (/^    "[^"]+": \{\},?$/.test(l)) { res.push(cur); cur = null; } continue; }
      cur.push(l);
      if (l === '    }' || l === '    },') { res.push(cur); cur = null; }
    }
    if (cur) throw new Error('open entry');
    return res.map(ls => { const last = ls.length - 1; ls[last] = ls[last].replace(/,$/, ''); return ls.join('\n'); });
  };
  const fix = entries(iFix + 1, iFixEnd, l => /^    "[^"]+": \{$/.test(l));
  const cases = entries(iCases + 1, iCasesEnd, l => l === '    {');
  const fixId = t => JSON.parse('{' + t + '}') && Object.keys(JSON.parse('{' + t + '}'))[0];
  const caseId = t => JSON.parse(t).id;
  return { head, tail, fix: fix.map(t => [fixId(t), t]), cases: cases.map(t => [caseId(t), t]) };
}
const b = split(read('base')), o = split(read('ours')), t = split(read('theirs'));
function merge(bs, os, ts, what) {
  const bm = new Map(bs), om = new Map(os), tm = new Map(ts);
  for (const [id] of bs) if (!om.has(id) || !tm.has(id)) throw new Error(`${what} ${id} removed on a side`);
  // result follows main's order for everything main has, each entry in main's text unless only the branch changed it;
  // the branch's additions follow, in the branch's order, after the base predecessor they followed on the branch.
  const res = [];
  const oursAfter = new Map(); let prev = null;
  for (const [id, text] of os) { if (bm.has(id)) { prev = id; continue; } if (tm.has(id)) throw new Error(`${what} ${id} added on both sides`); if (!oursAfter.has(prev)) oursAfter.set(prev, []); oursAfter.get(prev).push([id, text]); }
  // the last main-only entries directly after a base entry come before the branch's additions after that same entry
  let lastBase = null; const pending = [];
  const flush = () => { for (const e of pending.splice(0)) res.push(e); };
  const emitOurs = id => { for (const e of oursAfter.get(id) ?? []) res.push(e); oursAfter.delete(id); };
  for (const [id, tt] of ts) {
    if (bm.has(id)) {
      emitOurs(lastBase);
      const bt = bm.get(id), ot = om.get(id);
      let text;
      if (ot === bt) text = tt; else if (tt === bt) text = ot; else if (ot === tt) text = ot; else throw new Error(`${what} ${id} changed on both sides`);
      res.push([id, text]); lastBase = id;
    } else res.push([id, tt]);
  }
  emitOurs(lastBase);
  if (oursAfter.size) throw new Error('unplaced ' + [...oursAfter.keys()]);
  return res;
}
const fix = merge(b.fix, o.fix, t.fix, 'fixture');
const cases = merge(b.cases, o.cases, t.cases, 'case');
if (t.head.join('\n') !== b.head.join('\n')) throw new Error('main changed the head');
if (t.tail.join('\n') !== b.tail.join('\n') || o.tail.join('\n') !== b.tail.join('\n')) throw new Error('tail changed');
const text = [...o.head, fix.map(e => e[1]).join(',\n'), '  },', '  "cases": [', cases.map(e => e[1]).join(',\n'), ...o.tail].join('\n');
fs.writeFileSync(out, text);
const j = JSON.parse(text);
console.log('fixtures', Object.keys(j.fixtures).length, 'cases', j.cases.length, 'schemaVersion', j.schemaVersion);
// self-check: splitting and rejoining each input reproduces it
for (const [n, x] of [['base', b], ['ours', o], ['theirs', t]]) {
  const again = [...x.head, x.fix.map(e => e[1]).join(',\n'), '  },', '  "cases": [', x.cases.map(e => e[1]).join(',\n'), ...x.tail].join('\n');
  if (again !== read(n)) throw new Error('roundtrip ' + n);
}
// semantic check
const B = JSON.parse(read('base')), O = JSON.parse(read('ours')), T = JSON.parse(read('theirs'));
const eq = (a, c) => JSON.stringify(a) === JSON.stringify(c);
const bc = new Map(B.cases.map(c => [c.id, c])), oc = new Map(O.cases.map(c => [c.id, c])), tc = new Map(T.cases.map(c => [c.id, c]));
for (const c of j.cases) {
  const inO = oc.get(c.id), inT = tc.get(c.id);
  if (inT && !eq(c, inT) && !(inO && eq(inT, bc.get(c.id)) && eq(c, inO))) throw new Error('case differs from main: ' + c.id);
  if (!inT && !eq(c, inO)) throw new Error('case differs from branch: ' + c.id);
}
for (const id of [...oc.keys(), ...tc.keys()]) if (!j.cases.some(c => c.id === id)) throw new Error('lost ' + id);
for (const [k, v] of Object.entries(j.fixtures)) { const e = T.fixtures[k] ?? O.fixtures[k]; if (!eq(v, e)) throw new Error('fixture differs ' + k); }
for (const k of [...Object.keys(O.fixtures), ...Object.keys(T.fixtures)]) if (!(k in j.fixtures)) throw new Error('lost fixture ' + k);
if (new Set(j.cases.map(c => c.id)).size !== j.cases.length) throw new Error('duplicate case id');
console.log('ok: every case and fixture of both sides is present; main order kept, branch additions after their base predecessor');
