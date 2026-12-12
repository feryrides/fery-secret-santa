// Fery Secret Santa generator
// Run:  node generate.mjs            -> NEW draw + new codes
//       node generate.mjs --rebuild  -> keep the current draw and codes, only re-apply the page design
// A new draw writes:
//   index.html        -> safe to deploy (only encrypted data inside)
//   secret-codes.txt  -> one private code per person. NEVER publish this file.
// The pairings are never printed; only the person holding a code can decrypt their match.

import { randomInt, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
const SantaCrypto = createRequire(import.meta.url)("./src/santa-crypto.js");
import { writeFileSync, readFileSync, existsSync } from "node:fs";

const TEMPLATE = readFileSync(new URL("./src/template.html", import.meta.url), "utf8");
const CRYPTO = readFileSync(new URL("./src/santa-crypto.js", import.meta.url), "utf8");
const render = (entries) => TEMPLATE.replace("__CRYPTO__", () => CRYPTO).replace("__DATA__", () => JSON.stringify(entries));

if (process.argv.includes("--rebuild")) {
  const current = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  const entries = JSON.parse(current.match(/const DATA = (\[.*?\]);/)[1]);
  writeFileSync(new URL("./index.html", import.meta.url), render(entries));
  console.log(`Rebuilt index.html with the new design. Same draw, same codes (${entries.length} people).`);
  process.exit(0);
}

const NAMES = [
  "Ajay", "Anushka", "Arpita", "Himanshu", "Isha", "Kavita",
  "Mehak", "Pooja", "Ritul", "Sudhanshu", "Varnika", "Vindhaya",
];

// --- draw: one big loop (A -> B -> C ... -> A), so nobody gets themselves
// and no two people get each other.
// Optional private rules live in rules.local.json (git-ignored, never published).
// {"noGiftWithin": ["Name1", "Name2", ...]}  -> nobody in that list gives to another in it.
const rulesFile = new URL("./rules.local.json", import.meta.url);
const NO_GIFT_WITHIN = existsSync(rulesFile)
  ? (JSON.parse(readFileSync(rulesFile, "utf8")).noGiftWithin || [])
  : [];
for (const n of NO_GIFT_WITHIN) if (!NAMES.includes(n)) throw new Error(`rules.local.json: unknown name "${n}"`);

const breaksRule = (o) =>
  o.some((s, i) => NO_GIFT_WITHIN.includes(s) && NO_GIFT_WITHIN.includes(o[(i + 1) % o.length]));

let order;
do {
  order = [...NAMES];
  for (let i = order.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
} while (breaksRule(order));

// --- codes: 12 random chars (~60 bits), no look-alike letters
const ALPHA = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const makeCode = () =>
  Array.from({ length: 12 }, () => ALPHA[randomInt(ALPHA.length)])
    .join("").replace(/(.{4})(?=.)/g, "$1-");

const encrypt = (code, payload) => SantaCrypto.encrypt(code, payload, new Uint8Array(randomBytes(16)));

const entries = [];
const codeLines = [];
for (let i = 0; i < order.length; i++) {
  const santa = order[i];
  const giftee = order[(i + 1) % order.length];
  const code = makeCode();
  entries.push(encrypt(code, { s: santa, g: giftee }));
  codeLines.push({ santa, code });
}
// shuffle entries so their order leaks nothing
for (let i = entries.length - 1; i > 0; i--) {
  const j = randomInt(i + 1);
  [entries[i], entries[j]] = [entries[j], entries[i]];
}
codeLines.sort((a, b) => a.santa.localeCompare(b.santa));

writeFileSync(new URL("./index.html", import.meta.url), render(entries));
writeFileSync(
  new URL("./secret-codes.txt", import.meta.url),
  "FERY SECRET SANTA - PRIVATE CODES (send each person ONLY their own code; do not publish)\n" +
  "Tip: you can also send a link: <your-site-url>#CODE\n\n" +
  codeLines.map((l) => `${l.santa.padEnd(12)} ${l.code}`).join("\n") + "\n"
);
console.log(`Draw done for ${NAMES.length} people. Wrote index.html and secret-codes.txt (pairings not shown).`);
