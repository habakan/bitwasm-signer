// Compares the C parser with the one built on libwally-core: whether each accepts the PSBT, and the whole
// plan when both do. libwally reports every malformed PSBT the same way, so only accept/reject is compared.
// A fuzzed PSBT only libwally rejects is counted, not failed: its point and amount checks are the signer's here
//
//   node tools/check_wally_plan.mjs <c.wasm> <wally.wasm> <vector-dir>
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const [cPath, wPath, vecDir] = process.argv.slice(2);
const load = async (p) => (await WebAssembly.instantiate(readFileSync(p), {})).instance.exports;
const C = await load(cPath);
const W = await load(wPath);
const PLAN = 13368;
const FP = 0x73c5da0a;

function parse(e, bytes, fp) {
  new Uint8Array(e.memory.buffer).set(bytes, e.parser_input());
  const rc = e.parser_parse(bytes.length, fp);
  const mem = new Uint8Array(e.memory.buffer);
  return { rc, plan: rc ? null : Buffer.from(mem.slice(e.parser_plan(), e.parser_plan() + PLAN)) };
}

// Which field a plan offset falls in, so a difference says what it is
function field(off) {
  if (off < 24) return "header";
  if (off < 24 + 176 * 16) {
    const i = Math.floor((off - 24) / 176), o = (off - 24) % 176;
    const f = o < 32 ? "prev_txid" : o < 36 ? "prev_vout" : o < 40 ? "sequence" : o < 48 ? "amount"
      : o < 132 ? "spk" : o < 172 ? "key" : "sighash_type";
    return `inputs[${i}].${f}`;
  }
  if (off < 5016) {
    const i = Math.floor((off - 2840) / 136), o = (off - 2840) % 136;
    return `outputs[${i}].${o < 8 ? "amount" : o < 92 ? "spk" : "key"}`;
  }
  return `wscripts[${Math.floor((off - 5016) / 522)}]`;
}

const diffs = new Map();
let checks = 0;
function note(kind, what) {
  if (!diffs.has(kind)) diffs.set(kind, []);
  diffs.get(kind).push(what);
}
let stricter = 0;
function compare(name, b, fp, fuzzed = false) {
  checks++;
  const c = parse(C, b, fp), w = parse(W, b, fp);
  if (fuzzed && !c.rc && w.rc) return stricter++;
  if (!c.rc !== !w.rc) return note(c.rc ? `C rejects (rc=${c.rc}), wally accepts` : `wally rejects (rc=${w.rc}), C accepts`, name);
  if (c.rc) return;
  if (c.plan.equals(w.plan)) return;
  const fields = new Set();
  for (let i = 0; i < PLAN; i++) if (c.plan[i] !== w.plan[i]) fields.add(field(i));
  note(`plan differs: ${[...fields].join(", ")}`, name);
}

const files = readdirSync(vecDir).filter((f) => f.endsWith(".psbt")).sort();
for (const f of files) {
  const b = readFileSync(join(vecDir, f));
  for (const fp of [0, FP, FP ^ 1]) compare(`${f} fp=${fp.toString(16)}`, b, fp);
}

const seeds = files.filter((f) => f.startsWith("own_")).map((f) => readFileSync(join(vecDir, f)));
const N = Number(process.env.FUZZ ?? 20000);
let traps = 0;
for (let i = 0; i < N; i++) {
  const src = seeds[i % seeds.length];
  const b = Uint8Array.from(src);
  for (let k = 0, m = 1 + (i % 4); k < m; k++) b[Math.floor(Math.random() * b.length)] = Math.floor(Math.random() * 256);
  const n = i % 7 === 0 ? 1 + Math.floor(Math.random() * b.length) : b.length;
  const mutated = b.subarray(0, n);
  try {
    compare(`fuzz ${i} ${Buffer.from(mutated).toString("base64")}`, mutated, FP, true);
  } catch (e) {
    traps++;
    if (traps < 3) console.log(`TRAP: ${e.message.split("\n")[0]} ${Buffer.from(mutated).toString("base64")}`);
  }
}

let differ = 0;
for (const [kind, names] of diffs) {
  differ += names.length;
  console.log(`${names.length} x ${kind}`);
  for (const n of names.slice(0, 3)) console.log(`    ${n.length > 160 ? n.slice(0, 160) + "..." : n}`);
}
console.log(`${checks - differ - stricter}/${checks} agree, ${stricter} fuzzed rejected by libwally alone, ${traps} trapped`);
process.exit(differ || traps ? 1 : 0);
