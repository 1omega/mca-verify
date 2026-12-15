/**
 * Regenerates the generated part of test/vectors/ — the MCA conformance
 * suite. Run it with `npm run gen-vectors`, or with `npm run test:regen` to
 * regenerate and then test (use that after changing this file, so the tests
 * cannot depend on stale artifacts). `npm test` does NOT run it: the vectors
 * are checked in, other implementations copy them, and a plain test run must
 * check those bytes and leave the worktree clean.
 *
 * The Ed25519 keypairs are generated fresh on each run, so every signature
 * and every hash derived from one changes; everything else is fixed. Determinism of the *structure* (5-record chain, tampered/gap
 * variants, checkpoint, inclusion path, evidence bundle) is what matters —
 * tests only reference relationships the generator itself establishes.
 */

import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize } from "../src/canonicalize.js";
import { hashCanonical, recordHash, checkpointHash, keyIdFromPublicKeyPem, ZERO64 } from "../src/hash.js";
import { merkleRoot, auditPath } from "../src/merkle.js";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "vectors");
mkdirSync(outDir, { recursive: true });

const LOG_ID = "log.iondra.com/main";
const BASE_TS = Date.UTC(2026, 0, 15, 12, 0, 0); // 2026-01-15T12:00:00.000Z

// ─── Evidence bundles (never sent to the log — only their hashes are) ───────
const evidenceBundles = [
  { rail_receipt: { rail: "x402", tx: "0xaaa1", amount: "1.25", currency: "USD" }, note: "weather API call" },
  { rail_receipt: { rail: "x402", tx: "0xbbb2", amount: "4.00", currency: "USD" }, note: "dataset query" },
  { rail_receipt: { rail: "x402", tx: "0xccc3", amount: "0.75", currency: "USD" }, note: "image generation" },
  { rail_receipt: { rail: "x402", tx: "0xddd4", amount: "2.50", currency: "USD" }, note: "translation batch" },
  { rail_receipt: { rail: "x402", tx: "0xeee5", amount: "9.99", currency: "USD" }, note: "market data feed" },
];

// ─── 5-record valid chain with realistic x402 commerce triples ──────────────
const chain = [];
let prev = ZERO64;
for (let i = 0; i < 5; i++) {
  const ar = {
    mca_version: "0.1",
    record_id: `018f3c2a-0000-7000-8000-00000000000${i}`,
    log_id: LOG_ID,
    seq: i,
    timestamp: new Date(BASE_TS + i * 60_000).toISOString(),
    subject_type: "machine",
    subject_id: `spiffe://acme.example/agent/procurement-${i}`,
    action: "commerce.payment.executed",
    evidence_hash: hashCanonical(evidenceBundles[i]),
    prev_hash: prev,
    commerce: {
      rail: "x402",
      request_hash: hashCanonical({ method: "GET", endpoint: `https://api.vendor${i}.example/data` }),
      payment_hash: hashCanonical(evidenceBundles[i].rail_receipt),
      delivery_hash: hashCanonical({ content: `delivered-payload-${i}` }),
      amount: { value: evidenceBundles[i].rail_receipt.amount, currency: "USD" },
      counterparty: `api.vendor${i}.example`,
    },
  };
  chain.push(ar);
  prev = recordHash(ar);
}

const writeJsonl = (name, rows) =>
  writeFileSync(join(outDir, name), rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
const writeJson = (name, obj) =>
  writeFileSync(join(outDir, name), JSON.stringify(obj, null, 2) + "\n");

writeJsonl("chain-valid.jsonl", chain);

// Tampered: amount altered at seq 2 (breaks its record_hash → seq 3 link).
const tampered = chain.map((r) => JSON.parse(JSON.stringify(r)));
tampered[2].commerce.amount.value = "7500.00";
writeJsonl("chain-tampered.jsonl", tampered);

// Gap: seq 2 removed entirely.
writeJsonl("chain-gap.jsonl", chain.filter((r) => r.seq !== 2));

// ─── Checkpoint over range 0..4, Ed25519-signed ─────────────────────────────
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pubPem = publicKey.export({ type: "spki", format: "pem" });
writeFileSync(join(outDir, "log.pub.pem"), pubPem);

const cpUnsigned = {
  mca_version: "0.1",
  log_id: LOG_ID,
  checkpoint_id: "cp-0001",
  range: { from_seq: 0, to_seq: 4 },
  merkle_root: merkleRoot(chain.map(recordHash)),
  prev_checkpoint_hash: ZERO64, // genesis checkpoint
  hash_alg: "sha-256",
  timestamp: new Date(BASE_TS + 5 * 60_000).toISOString(),
};
const sigBytes = cryptoSign(null, Buffer.from(canonicalize(cpUnsigned), "utf8"), privateKey);
const checkpoint = {
  ...cpUnsigned,
  signature: { alg: "ed25519", key_id: "log-main-2026-01", sig: sigBytes.toString("base64url") },
  witnesses: [],
};
writeJson("checkpoint-valid.json", checkpoint);

// Forged: wrong merkle_root, signature kept (covers the ORIGINAL body).
const forged = JSON.parse(JSON.stringify(checkpoint));
forged.merkle_root = merkleRoot(chain.map(recordHash)).replace(/^./, forged.merkle_root[0] === "a" ? "b" : "a");
writeJson("checkpoint-forged.json", forged);

// ─── Witnessed checkpoint (addendum 0.1.1, spec §8) ─────────────────────────
// An independent witness cosigns the SAME canonical bytes the operator signed.
const witness = generateKeyPairSync("ed25519");
const witnessPem = witness.publicKey.export({ type: "spki", format: "pem" });
writeFileSync(join(outDir, "witness.pub.pem"), witnessPem);
const witnessEntry = {
  witness_id: "witness.example.org",
  key_id: keyIdFromPublicKeyPem(witnessPem),
  alg: "ed25519",
  timestamp: new Date(BASE_TS + 6 * 60_000).toISOString(),
  sig: cryptoSign(null, Buffer.from(canonicalize(cpUnsigned), "utf8"), witness.privateKey).toString("base64url"),
};
writeJson("checkpoint-witnessed.json", { ...checkpoint, witnesses: [witnessEntry] });
// Bad witness: a cosignature that does not cover this checkpoint's bytes.
const strayCp = { ...cpUnsigned, timestamp: new Date(BASE_TS + 7 * 60_000).toISOString() };
writeJson("checkpoint-witness-forged.json", {
  ...checkpoint,
  witnesses: [{ ...witnessEntry, sig: cryptoSign(null, Buffer.from(canonicalize(strayCp), "utf8"), witness.privateKey).toString("base64url") }],
});

// ─── Inclusion proof for the seq 3 record ────────────────────────────────────
writeJson("inclusion-record.json", chain[3]);
writeJson("inclusion-path.json", auditPath(chain.map(recordHash), 3));
// The same proof in the object form a log serves (addendum 0.1.1).
writeJson("inclusion-wrapped.json", {
  checkpoint_id: checkpoint.checkpoint_id,
  record_hash: recordHash(chain[3]),
  leaf_index: 3,
  tree_size: 5,
  audit_path: auditPath(chain.map(recordHash), 3),
  merkle_root: checkpoint.merkle_root,
});
writeJson("evidence-3.json", evidenceBundles[3]);

// ─── v0.2: the checkpoint chain link (spec §6.3) ────────────────────────────
// One log, four checkpoints over the 5-record chain above, with its own keys
// so this directory stays self-consistent:
//
//   cp-1  0.1  seq 0-1  genesis
//   cp-2  0.1  seq 2    link = full form of cp-1 AS EMITTED (one witness)
//   cp-3  0.2  seq 3    link = checkpoint_hash(cp-2)      <- the transition
//   cp-4  0.2  seq 4    link = checkpoint_hash(cp-3)
//
// Each checkpoint is written "as emitted" and "as served later", after a
// second witness cosigned and the log merged the entry. expected.json states
// the result a conforming verifier reports for every (checkpoint, prev) pair.
const v02Dir = join(outDir, "v02");
mkdirSync(v02Dir, { recursive: true });
const v2Json = (name, obj) => writeFileSync(join(v02Dir, name), JSON.stringify(obj, null, 2) + "\n");
const v2Key = (name) => {
  const k = generateKeyPairSync("ed25519");
  const pem = k.publicKey.export({ type: "spki", format: "pem" });
  writeFileSync(join(v02Dir, `${name}.pub.pem`), pem);
  return { privateKey: k.privateKey, key_id: keyIdFromPublicKeyPem(pem) };
};
const v2Log = v2Key("log");
const v2WitA = { ...v2Key("witness-a"), witness_id: "witness.a.example" };
const v2WitB = { ...v2Key("witness-b"), witness_id: "witness.b.example" };
const signBody = (body, key) => cryptoSign(null, Buffer.from(canonicalize(body), "utf8"), key).toString("base64url");
const cosign = (body, w, minute) => ({
  witness_id: w.witness_id, key_id: w.key_id, alg: "ed25519",
  timestamp: new Date(BASE_TS + minute * 60_000).toISOString(), sig: signBody(body, w.privateKey),
});
function v2Checkpoint({ n, version, from, to, prev, minute, id }) {
  const body = {
    mca_version: version, log_id: LOG_ID, checkpoint_id: id ?? `t-cp-${n}`,
    range: { from_seq: from, to_seq: to }, merkle_root: merkleRoot(chain.slice(from, to + 1).map(recordHash)),
    prev_checkpoint_hash: prev, hash_alg: "sha-256", timestamp: new Date(BASE_TS + minute * 60_000).toISOString(),
  };
  const signed = { ...body, signature: { alg: "ed25519", key_id: v2Log.key_id, sig: signBody(body, v2Log.privateKey) } };
  const a = cosign(body, v2WitA, minute + 1);
  const b = cosign(body, v2WitB, minute + 30); // arrives late
  return { emitted: { ...signed, witnesses: [a] }, served: { ...signed, witnesses: [a, b] }, signed, a, b };
}
[[1, 0, 1], [2, 2, 2], [3, 3, 3], [4, 4, 4]].forEach(([n, from, to]) =>
  writeFileSync(join(v02Dir, `records-cp-${n}.jsonl`), chain.slice(from, to + 1).map((r) => JSON.stringify(r)).join("\n") + "\n"));

const t1 = v2Checkpoint({ n: 1, version: "0.1", from: 0, to: 1, prev: ZERO64, minute: 10 });
const t2 = v2Checkpoint({ n: 2, version: "0.1", from: 2, to: 2, prev: hashCanonical(t1.emitted), minute: 20 });
const t3 = v2Checkpoint({ n: 3, version: "0.2", from: 3, to: 3, prev: checkpointHash(t2.emitted), minute: 80 });
const t4 = v2Checkpoint({ n: 4, version: "0.2", from: 4, to: 4, prev: checkpointHash(t3.emitted), minute: 140 });
for (const [n, t] of [[1, t1], [2, t2], [3, t3], [4, t4]]) {
  v2Json(`cp-${n}.emitted.json`, t.emitted);
  v2Json(`cp-${n}.served.json`, t.served);
}
// A copy of cp-1 taken before witness A's entry was merged: fewer entries than the 0.1 link covers.
v2Json("cp-1.cached-early.json", { ...t1.signed, witnesses: [] });
// Other copies of cp-3 a verifier may hold: none of them changes its checkpoint_hash.
v2Json("cp-3.no-witnesses-member.json", t3.signed);
v2Json("cp-3.empty-witnesses.json", { ...t3.signed, witnesses: [] });
v2Json("cp-3.reordered.json", { ...t3.signed, witnesses: [t3.b, t3.a] });
// Copies that are NOT cp-3: a changed body (new `notes`), signature left as it was.
v2Json("cp-3.altered-body.json", { ...t3.emitted, notes: { sealed_history: true } });
// Operator mistakes, each correctly signed by the log key.
v2Json("cp-4.full-form-link.json", v2Checkpoint({ n: 4, version: "0.2", from: 4, to: 4, prev: hashCanonical(t3.emitted), minute: 140 }).emitted);
v2Json("cp-4.downgrade.json", v2Checkpoint({ n: 4, version: "0.1", from: 4, to: 4, prev: hashCanonical(t3.emitted), minute: 140 }).emitted);
v2Json("cp-2.signed-body-link.json", v2Checkpoint({ n: 2, version: "0.1", from: 2, to: 2, prev: checkpointHash(t1.emitted), minute: 20 }).emitted);
// A checkpoint of another log offered as the previous one.
const otherLog = { ...t3.signed, log_id: `${LOG_ID}/other`, witnesses: [] };
v2Json("cp-3.other-log.json", otherLog);
v2Json("cp-4.links-other-log.json", v2Checkpoint({ n: 4, version: "0.2", from: 4, to: 4, prev: checkpointHash(otherLog), minute: 140 }).emitted);

const A = `WITNESSED:${v2WitA.witness_id}`, B = `WITNESSED:${v2WitB.witness_id}`;
const LATE = `PREV_WITNESS_ADDED_AFTER_LINK:${v2WitB.witness_id}`;
const BROKEN = "checkpoint-chain-broken:prev_checkpoint_hash-mismatch";
v2Json("expected.json", {
  about: "MCA v0.2 checkpoint-link vectors. For each case: verify `cp` with `records`, the log key, both witness keys and `prev` (when given). `reasons` is the exact list, in order.",
  checkpoint_hash: { "t-cp-1": checkpointHash(t1.emitted), "t-cp-2": checkpointHash(t2.emitted), "t-cp-3": checkpointHash(t3.emitted), "t-cp-4": checkpointHash(t4.emitted) },
  cases: [
    { name: "0.1 genesis", cp: "cp-1.emitted.json", records: "records-cp-1.jsonl", result: "VALID", reasons: [A] },
    { name: "0.1 link, previous checkpoint as it was when the link was made", cp: "cp-2.emitted.json", prev: "cp-1.emitted.json", records: "records-cp-2.jsonl", result: "VALID", reasons: [A] },
    { name: "0.1 link, a witness was merged into the previous checkpoint afterwards", cp: "cp-2.emitted.json", prev: "cp-1.served.json", records: "records-cp-2.jsonl", result: "VALID", reasons: [LATE, A] },
    { name: "0.1 link, cached previous checkpoint that lacks a witness entry the link covered", cp: "cp-2.emitted.json", prev: "cp-1.cached-early.json", records: "records-cp-2.jsonl", result: "INVALID", reasons: [BROKEN],
      note: "A 0.1 link cannot be checked from a copy taken before the covered witness entry was merged. Fetch the served copy, confirm it has the same checkpoint_hash as the cached one, and verify against that." },
    { name: "0.1 checkpoint that uses the 0.2 form", cp: "cp-2.signed-body-link.json", prev: "cp-1.emitted.json", records: "records-cp-2.jsonl", result: "INVALID", reasons: ["checkpoint-chain-broken:link-is-the-0.2-signed-body-form-in-a-0.1-checkpoint"] },
    { name: "transition: first 0.2 checkpoint links to the last 0.1 checkpoint, as emitted", cp: "cp-3.emitted.json", prev: "cp-2.emitted.json", records: "records-cp-3.jsonl", result: "VALID", reasons: [A] },
    { name: "transition: the same, previous checkpoint as served later with a late witness", cp: "cp-3.served.json", prev: "cp-2.served.json", records: "records-cp-3.jsonl", result: "VALID", reasons: [A, B] },
    { name: "0.2 link, previous checkpoint as emitted", cp: "cp-4.emitted.json", prev: "cp-3.emitted.json", records: "records-cp-4.jsonl", result: "VALID", reasons: [A] },
    { name: "0.2 link, previous checkpoint with a late witness", cp: "cp-4.emitted.json", prev: "cp-3.served.json", records: "records-cp-4.jsonl", result: "VALID", reasons: [A] },
    { name: "0.2 link, cached previous checkpoint with no witnesses member", cp: "cp-4.emitted.json", prev: "cp-3.no-witnesses-member.json", records: "records-cp-4.jsonl", result: "VALID", reasons: [A] },
    { name: "0.2 link, previous checkpoint with an empty witnesses array", cp: "cp-4.emitted.json", prev: "cp-3.empty-witnesses.json", records: "records-cp-4.jsonl", result: "VALID", reasons: [A] },
    { name: "0.2 link, previous checkpoint with witnesses in another order", cp: "cp-4.emitted.json", prev: "cp-3.reordered.json", records: "records-cp-4.jsonl", result: "VALID", reasons: [A] },
    { name: "0.2 link, previous checkpoint body altered", cp: "cp-4.emitted.json", prev: "cp-3.altered-body.json", records: "records-cp-4.jsonl", result: "INVALID", reasons: [BROKEN] },
    { name: "0.2 link, wrong previous checkpoint", cp: "cp-4.emitted.json", prev: "cp-2.emitted.json", records: "records-cp-4.jsonl", result: "INVALID", reasons: [BROKEN] },
    { name: "0.2 checkpoint that uses the 0.1 full form", cp: "cp-4.full-form-link.json", prev: "cp-3.emitted.json", records: "records-cp-4.jsonl", result: "INVALID", reasons: ["checkpoint-chain-broken:link-is-the-0.1-full-form-in-a-0.2-checkpoint"] },
    { name: "0.1 checkpoint after a 0.2 checkpoint", cp: "cp-4.downgrade.json", prev: "cp-3.emitted.json", records: "records-cp-4.jsonl", result: "INVALID", reasons: ["checkpoint-chain-broken:version-downgrade:0.1-after-0.2"] },
    { name: "previous checkpoint from another log", cp: "cp-4.links-other-log.json", prev: "cp-3.other-log.json", records: "records-cp-4.jsonl", result: "INVALID", reasons: ["checkpoint-chain-broken:prev-checkpoint-is-from-another-log"] },
  ],
});

// ─── Consistency checks (spec §3, §6, §6.3) ─────────────────────────────────
// What a verifier checks beyond hashes and signatures: a Checkpoint's range
// starts where the previous one ended, its records name its Log, a served
// `record_hash` equals the recomputed one, and a 0.2 Checkpoint repeats no
// member name and holds only integers. Its own directory and its own key, so
// the sets above keep their bytes. No witnesses: every VALID case reports
// UNWITNESSED. expected.json states the result of every case.
const ccDir = join(outDir, "consistency");
mkdirSync(ccDir, { recursive: true });
const ccText = (name, text) => writeFileSync(join(ccDir, name), text);
const ccJson = (name, obj) => ccText(name, JSON.stringify(obj, null, 2) + "\n");
const ccJsonl = (name, rows) => ccText(name, rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
const ccKeys = generateKeyPairSync("ed25519");
const ccPem = ccKeys.publicKey.export({ type: "spki", format: "pem" });
ccText("log.pub.pem", ccPem);
const ccKeyId = keyIdFromPublicKeyPem(ccPem);
/** A signed Checkpoint over `records`. `extra` adds body members, for example `notes`. */
function ccCheckpoint({ id, version = "0.2", from, to, prev, minute, records, logId = LOG_ID, extra = {} }) {
  const body = {
    mca_version: version, log_id: logId, checkpoint_id: id,
    range: { from_seq: from, to_seq: to }, merkle_root: merkleRoot((records ?? chain.slice(from, to + 1)).map(recordHash)),
    prev_checkpoint_hash: prev, hash_alg: "sha-256", timestamp: new Date(BASE_TS + minute * 60_000).toISOString(), ...extra,
  };
  return { ...body, signature: { alg: "ed25519", key_id: ccKeyId, sig: signBody(body, ccKeys.privateKey) }, witnesses: [] };
}
/** The pretty-printed text of `obj` with one top-level member written twice: first with the value `first`, then with its own value, which is the one a last-wins parser keeps. */
function repeatMember(obj, name, first = obj[name]) {
  const text = JSON.stringify(obj, null, 2) + "\n";
  const line = `  ${JSON.stringify(name)}: ${JSON.stringify(obj[name])},\n`;
  if (text.split(line).length !== 2) throw new Error(`repeatMember: ${name} is not a one-line top-level member`);
  return text.replace(line, `  ${JSON.stringify(name)}: ${JSON.stringify(first)},\n` + line);
}

// A 0.2 Log: c-1 (seq 0-1, genesis), c-2 (seq 2), c-3 (seq 3).
const c1 = ccCheckpoint({ id: "c-1", from: 0, to: 1, prev: ZERO64, minute: 10 });
const c2 = ccCheckpoint({ id: "c-2", from: 2, to: 2, prev: checkpointHash(c1), minute: 20 });
const c3 = ccCheckpoint({ id: "c-3", from: 3, to: 3, prev: checkpointHash(c2), minute: 30 });
ccJson("c-1.json", c1);
ccJson("c-2.json", c2);
ccJson("c-3.json", c3);
ccJsonl("records-seq-0-1.jsonl", chain.slice(0, 2));
ccJsonl("records-seq-2.jsonl", chain.slice(2, 3));
ccJsonl("records-seq-3.jsonl", chain.slice(3, 4));
ccJsonl("records-seq-4.jsonl", chain.slice(4, 5));
ccJsonl("records-seq-2-3.jsonl", chain.slice(2, 4));

// Range adjacency. Each is correctly signed and its link holds: only the range is wrong.
ccJson("c-3.skips-seq-3.json", ccCheckpoint({ id: "c-3", from: 4, to: 4, prev: checkpointHash(c2), minute: 30 }));
ccJson("c-3.overlaps-seq-2.json", ccCheckpoint({ id: "c-3", from: 2, to: 3, prev: checkpointHash(c2), minute: 30 }));
// The same rule on a 0.1 link: a 0.1 Log of two Checkpoints, the second skipping seq 2.
const a1 = ccCheckpoint({ id: "a-1", version: "0.1", from: 0, to: 1, prev: ZERO64, minute: 10 });
ccJson("a-1.json", a1);
const a2 = ccCheckpoint({ id: "a-2", version: "0.1", from: 2, to: 2, prev: hashCanonical(a1), minute: 20 });
ccJson("a-2.json", a2);
ccJson("a-2.skips-seq-2.json", ccCheckpoint({ id: "a-2", version: "0.1", from: 3, to: 3, prev: hashCanonical(a1), minute: 20 }));

// Records of another Log under a Checkpoint: its root is over exactly these records, so only the Log name is wrong.
const foreign = [{ ...chain[2], log_id: `${LOG_ID}/other` }];
ccJsonl("records-seq-2.other-log.jsonl", foreign);
ccJson("c-2.covers-other-log.json", ccCheckpoint({ id: "c-2", from: 2, to: 2, prev: checkpointHash(c1), minute: 20, records: foreign }));

// Served `record_hash` (0.1.1 served form): right, and wrong.
const served = (r) => ({ ...r, record_hash: recordHash(r) });
const WRONG_HASH = "f".repeat(64);
ccJsonl("records-seq-2.served.jsonl", [served(chain[2])]);
ccJsonl("records-seq-2.served-wrong-hash.jsonl", [{ ...chain[2], record_hash: WRONG_HASH }]);
ccJson("record-seq-2.served.json", served(chain[2]));
ccJson("record-seq-2.served-wrong-hash.json", { ...chain[2], record_hash: WRONG_HASH });
ccJsonl("chain.served.jsonl", chain.map(served));
ccJsonl("chain.served-wrong-hash-at-seq-2.jsonl", chain.map((r, i) => (i === 2 ? { ...r, record_hash: WRONG_HASH } : served(r))));
// Inclusion of seq 2 under c-2 (a one-leaf tree: the audit path is empty).
ccJson("inclusion-seq-2.path.json", auditPath([recordHash(chain[2])], 0));
ccJson("c-2.other-log.json", { ...c2, log_id: `${LOG_ID}/other` });

// Repeated member names. The text is c-2 with one member written twice; what
// a parser makes of it depends on which copy it keeps.
ccText("c-2.repeated-name.json", repeatMember(c2, "hash_alg")); // both copies equal: every parser reads c-2
ccText("c-2.repeated-name-two-values.json", repeatMember(c2, "timestamp", new Date(BASE_TS).toISOString())); // a last-wins parser reads c-2, a first-wins parser another body
ccText("a-2.repeated-name.json", repeatMember(a2, "hash_alg")); // a 0.1 checkpoint: the constraint does not apply
// `mca_version` written twice: a last-wins parser reads the 0.1 checkpoint a-2, a first-wins parser a 0.2 one. Neither reading is accepted.
ccText("a-2.two-versions.json", repeatMember(a2, "mca_version", "0.2"));
ccText("a-1.two-versions.json", repeatMember(a1, "mca_version", "0.2"));

// Numbers in the body. Each is correctly signed over the body as written.
ccJson("c-2.fraction-in-body.json", ccCheckpoint({ id: "c-2", from: 2, to: 2, prev: checkpointHash(c1), minute: 20, extra: { notes: { weight: 1.5 } } }));
ccJson("c-2.integer-at-2-to-the-53.json", ccCheckpoint({ id: "c-2", from: 2, to: 2, prev: checkpointHash(c1), minute: 20, extra: { notes: { count: 2 ** 53 } } }));
ccJson("c-2.largest-integer.json", ccCheckpoint({ id: "c-2", from: 2, to: 2, prev: checkpointHash(c1), minute: 20, extra: { notes: { count: 2 ** 53 - 1 } } }));
ccJson("a-2.fraction-in-body.json", ccCheckpoint({ id: "a-2", version: "0.1", from: 2, to: 2, prev: hashCanonical(a1), minute: 20, extra: { notes: { weight: 1.5 } } }));

const U = "UNWITNESSED";
ccJson("expected.json", {
  about: "MCA consistency-check vectors (spec sections 3, 6 and 6.3). Each case names its `check`: `checkpoint` (verify `cp` with `records`, the log key and `prev` when given, passing the verifier the text of `cp` and `prev` as well as their parsed values), `record`, `chain`, or `inclusion` (`record`, `proof`, `cp`). `reasons` is the exact list, in order.",
  cases: [
    { name: "baseline: 0.2 genesis", check: "checkpoint", cp: "c-1.json", records: "records-seq-0-1.jsonl", result: "VALID", reasons: [U] },
    { name: "baseline: 0.2 link, ranges adjacent", check: "checkpoint", cp: "c-2.json", prev: "c-1.json", records: "records-seq-2.jsonl", result: "VALID", reasons: [U] },
    { name: "baseline: 0.1 link, ranges adjacent", check: "checkpoint", cp: "a-2.json", prev: "a-1.json", records: "records-seq-2.jsonl", result: "VALID", reasons: [U] },
    { name: "range: a checkpoint that skips a record of the log", check: "checkpoint", cp: "c-3.skips-seq-3.json", prev: "c-2.json", records: "records-seq-4.jsonl", result: "INVALID", reasons: ["checkpoint-chain-broken:range-not-adjacent:previous-ends-at-seq-2-this-starts-at-seq-4"] },
    { name: "range: a checkpoint that covers a record the previous one already covered", check: "checkpoint", cp: "c-3.overlaps-seq-2.json", prev: "c-2.json", records: "records-seq-2-3.jsonl", result: "INVALID", reasons: ["checkpoint-chain-broken:range-not-adjacent:previous-ends-at-seq-2-this-starts-at-seq-2"] },
    { name: "range: the rule holds on a 0.1 link too", check: "checkpoint", cp: "a-2.skips-seq-2.json", prev: "a-1.json", records: "records-seq-3.jsonl", result: "INVALID", reasons: ["checkpoint-chain-broken:range-not-adjacent:previous-ends-at-seq-1-this-starts-at-seq-3"] },
    { name: "range: a supplied checkpoint that is not the previous one is a hash mismatch, as before", check: "checkpoint", cp: "c-3.json", prev: "c-1.json", records: "records-seq-3.jsonl", result: "INVALID", reasons: [BROKEN] },
    { name: "log: records of another log under a checkpoint", check: "checkpoint", cp: "c-2.covers-other-log.json", prev: "c-1.json", records: "records-seq-2.other-log.jsonl", result: "INVALID", reasons: ["range-record-mismatch:position-0-is-from-another-log"] },
    { name: "log: inclusion of a record under a checkpoint of another log", check: "inclusion", record: "record-seq-2.served.json", proof: "inclusion-seq-2.path.json", cp: "c-2.other-log.json", result: "INVALID", reasons: ["record-checkpoint-mismatch:log_id"] },
    { name: "served record_hash: right, in a record", check: "record", record: "record-seq-2.served.json", result: "VALID", reasons: [] },
    { name: "served record_hash: wrong, in a record", check: "record", record: "record-seq-2.served-wrong-hash.json", result: "INVALID", reasons: ["record_hash-mismatch:served-value-differs-from-recomputed"] },
    { name: "served record_hash: right, in every record of a chain", check: "chain", records: "chain.served.jsonl", result: "VALID", reasons: [] },
    { name: "served record_hash: wrong, in one record of a chain", check: "chain", records: "chain.served-wrong-hash-at-seq-2.jsonl", result: "INVALID", reasons: ["seq2:record_hash-mismatch:served-value-differs-from-recomputed"] },
    { name: "served record_hash: right, under a checkpoint", check: "checkpoint", cp: "c-2.json", prev: "c-1.json", records: "records-seq-2.served.jsonl", result: "VALID", reasons: [U] },
    { name: "served record_hash: wrong, under a checkpoint whose root is right", check: "checkpoint", cp: "c-2.json", prev: "c-1.json", records: "records-seq-2.served-wrong-hash.jsonl", result: "INVALID", reasons: ["range-record-mismatch:position-0-served-record_hash-differs"] },
    { name: "served record_hash: right, in an inclusion proof", check: "inclusion", record: "record-seq-2.served.json", proof: "inclusion-seq-2.path.json", cp: "c-2.json", result: "VALID", reasons: [] },
    { name: "served record_hash: wrong, in an inclusion proof whose path is right", check: "inclusion", record: "record-seq-2.served-wrong-hash.json", proof: "inclusion-seq-2.path.json", cp: "c-2.json", result: "INVALID", reasons: ["record_hash-mismatch:served-value-differs-from-recomputed"] },
    { name: "repeated name: a 0.2 checkpoint with one member written twice, both copies equal", check: "checkpoint", cp: "c-2.repeated-name.json", prev: "c-1.json", records: "records-seq-2.jsonl", result: "INVALID", reasons: ["repeated-member-name:/hash_alg"] },
    { name: "repeated name: a 0.2 checkpoint with one member written twice, the copies differing", check: "checkpoint", cp: "c-2.repeated-name-two-values.json", prev: "c-1.json", records: "records-seq-2.jsonl", result: "INVALID", reasons: ["repeated-member-name:/timestamp"],
      note: "A parser that keeps the last copy reads a correctly signed checkpoint; one that keeps the first reads a body the signature does not cover. A verifier that does not look at the text reports VALID or a bad signature depending on its parser." },
    { name: "repeated name: no link is checked against a 0.2 previous checkpoint that repeats a name", check: "checkpoint", cp: "c-3.json", prev: "c-2.repeated-name.json", records: "records-seq-3.jsonl", result: "INVALID", reasons: ["bad-prev-checkpoint:repeated-member-name:/hash_alg"] },
    { name: "repeated name: the constraint does not apply to a 0.1 checkpoint", check: "checkpoint", cp: "a-2.repeated-name.json", prev: "a-1.json", records: "records-seq-2.jsonl", result: "VALID", reasons: [U] },
    { name: "repeated name: mca_version written as 0.2 and as 0.1 is refused whichever copy a parser keeps", check: "checkpoint", cp: "a-2.two-versions.json", prev: "a-1.json", records: "records-seq-2.jsonl", result: "INVALID", reasons: ["repeated-member-name:/mca_version"],
      note: "The version selects the rules. A parser that keeps the last copy reads a correctly signed 0.1 checkpoint, to which the 0.2 constraints do not apply; one that keeps the first reads a 0.2 checkpoint." },
    { name: "repeated name: no link is checked against a previous checkpoint that writes mca_version twice", check: "checkpoint", cp: "a-2.json", prev: "a-1.two-versions.json", records: "records-seq-2.jsonl", result: "INVALID", reasons: ["bad-prev-checkpoint:repeated-member-name:/mca_version"] },
    { name: "numbers: a fraction in the body of a 0.2 checkpoint", check: "checkpoint", cp: "c-2.fraction-in-body.json", prev: "c-1.json", records: "records-seq-2.jsonl", result: "INVALID", reasons: ["body-number-not-an-integer-below-2^53:/notes/weight"] },
    { name: "numbers: an integer of 2^53 in the body of a 0.2 checkpoint", check: "checkpoint", cp: "c-2.integer-at-2-to-the-53.json", prev: "c-1.json", records: "records-seq-2.jsonl", result: "INVALID", reasons: ["body-number-not-an-integer-below-2^53:/notes/count"] },
    { name: "numbers: 2^53 - 1 is the largest integer a 0.2 body may hold", check: "checkpoint", cp: "c-2.largest-integer.json", prev: "c-1.json", records: "records-seq-2.jsonl", result: "VALID", reasons: [U] },
    { name: "numbers: the constraint does not apply to a 0.1 checkpoint", check: "checkpoint", cp: "a-2.fraction-in-body.json", prev: "a-1.json", records: "records-seq-2.jsonl", result: "VALID", reasons: [U] },
  ],
});

console.log(`gen-vectors: wrote 13 files to ${outDir}, the v0.2 set to ${v02Dir} and the consistency set to ${ccDir}`);
