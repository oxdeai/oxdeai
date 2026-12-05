// SPDX-License-Identifier: Apache-2.0
//
// Reproducible AuthorizationV1 precedence fixtures for step pairs (#448).
// Two-defect cases cover the step pairs 2/4, 4/6, 6/7, 7/8, 7/9, 9/10 and
// 11/12 (SG-020). Single-defect cases pin steps 1, 3 and 16 as determining
// steps (SG-015), `now == expiry`, and the flat signature shape (G-16).
// Every case is decided by verification-v1.md §5 and §9.1 (determining code =
// the first failing step). Self-contained: node:crypto only.
//
// TEST KEY ONLY - the repository's public conformance fixture key. Never fund.
//
// The committed corpus is docs/spec/test-vectors/authorization-precedence-pairs-v1.json.
// Ed25519 signatures are deterministic, so regeneration is byte-identical.
//
// Usage:
//   node scripts/repro/authorization-precedence-pairs-fixtures.mjs           # print to stdout
//   node scripts/repro/authorization-precedence-pairs-fixtures.mjs --check   # exit 1 if the committed corpus drifts
//   node scripts/repro/authorization-precedence-pairs-fixtures.mjs --write   # rewrite the committed corpus

import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CORPUS = resolve(dirname(fileURLToPath(import.meta.url)), "../../docs/spec/test-vectors/authorization-precedence-pairs-v1.json");

const PRIVATE_PEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIBx0hBPi6cIYPo/JZbavNXDDLlfV1vj+IyS+R4oq2Zvx
-----END PRIVATE KEY-----`;
const priv = createPrivateKey(PRIVATE_PEM);
const PUBLIC_PEM = createPublicKey(priv).export({ format: "pem", type: "spki" }).toString();
const DOMAIN = "OXDEAI_AUTH_V1\n";
const NOW = 1730000010;
const ISSUER = "oxdeai.policy-engine";
const KID = "2026-01";

function canon(v) {
  if (v === null) return "null";
  if (typeof v === "string") return JSON.stringify(v.normalize("NFC"));
  if (typeof v === "number") { if (!Number.isSafeInteger(v)) throw new Error("UNSUPPORTED_NUMBER"); return String(v); }
  if (typeof v === "boolean") return String(v);
  if (Array.isArray(v)) return `[${v.map(canon).join(",")}]`;
  const keys = Object.keys(v).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}`;
}

// Core-native (Encoding A) nested signature. The preimage is the signed
// top-level fields (including top-level alg/kid); `extra` carries fields that
// are outside the preimage (for example an unknown field) and is added unsigned.
function nested(fields, { tamper = false, extra = {} } = {}) {
  let s = sign(null, Buffer.concat([Buffer.from(DOMAIN), Buffer.from(canon(fields), "utf8")]), priv).toString("base64");
  if (tamper) s = (s[0] === "A" ? "B" : "A") + s.slice(1);
  return { ...fields, ...extra, signature: { alg: "Ed25519", kid: fields.kid, sig: s } };
}

// Flat signature shape (G-16): top-level alg/kid and a string signature. The
// preimage is the flat AuthorizationV1 field set (no expires_at, no signature).
function flat(fields, { extra = {} } = {}) {
  const pre = {
    auth_id: fields.auth_id, issuer: fields.issuer, audience: fields.audience,
    intent_hash: fields.intent_hash, state_hash: fields.state_hash, policy_id: fields.policy_id,
    decision: fields.decision, issued_at: fields.issued_at, alg: fields.alg, kid: fields.kid,
  };
  if (fields.expiry !== undefined) pre.expiry = fields.expiry;
  const s = sign(null, Buffer.concat([Buffer.from(DOMAIN), Buffer.from(canon(pre), "utf8")]), priv).toString("base64");
  return { ...fields, ...extra, signature: s };
}

const base = {
  auth_id: "f".repeat(64), issuer: ISSUER, audience: "merchant-gateway",
  decision: "ALLOW", intent_hash: "a".repeat(64), state_hash: "b".repeat(64),
  policy_id: "c".repeat(64), issued_at: 1730000000, expiry: 1730000060,
  alg: "Ed25519", kid: KID,
};
const id = (k) => ({ ...base, auth_id: k.repeat(64) });
const keyset = (extra = {}) => [{ issuer: ISSUER, version: "1", keys: [{ kid: KID, alg: "Ed25519", public_key: PUBLIC_PEM, ...extra }] }];
const otherAuthority = [{ issuer: ISSUER, policyId: "e".repeat(64) }];

const vectors = [];
const add = (id, description, defects, artifact, options, expected) => {
  vectors.push({ id, description, defects, artifact, options, expected });
};
const deny = (step, code) => ({ status: "invalid", step, determining_code: code });
const allow = { status: "ok", step: null, determining_code: null };

// Two-defect step pairs (SG-020).
add("pp-2-4", "Unknown top-level field (step 2) and decision DENY (step 4)", ["unknown-field", "decision-invalid"],
  nested({ ...id("2"), decision: "DENY" }, { extra: { memo: "x" } }), {}, deny(2, "AUTH_SIGNATURE_INVALID"));
add("pp-4-6", "decision DENY (step 4) and issuer differs from expectedIssuer (step 6)", ["decision-invalid", "issuer-mismatch"],
  nested({ ...id("4"), decision: "DENY", issuer: "other.issuer" }), {}, deny(4, "AUTH_DECISION_INVALID"));
add("pp-6-7", "Issuer differs from expectedIssuer (step 6) and issuer/policy pair not trusted (step 7)", ["issuer-mismatch", "authority-not-authorized"],
  nested({ ...id("6"), issuer: "other.issuer" }), { trustedAuthorizationAuthorities: otherAuthority }, deny(6, "AUTH_ISSUER_MISMATCH"));
add("pp-7-8", "Issuer/policy pair not trusted (step 7) and unknown kid (step 8)", ["authority-not-authorized", "kid-unknown"],
  nested({ ...id("7"), kid: "k-unknown" }), { trustedAuthorizationAuthorities: otherAuthority }, deny(7, "AUTH_ISSUER_POLICY_NOT_AUTHORIZED"));
add("pp-7-9", "Issuer/policy pair not trusted (step 7) and key outside its validity window (step 9)", ["authority-not-authorized", "key-inactive"],
  nested(id("9")), { trustedAuthorizationAuthorities: otherAuthority, trustedKeySets: keyset({ not_after: NOW - 5 }) }, deny(7, "AUTH_ISSUER_POLICY_NOT_AUTHORIZED"));
add("pp-9-10", "Key outside its validity window (step 9) and tampered signature (step 10)", ["key-inactive", "signature-invalid"],
  nested(id("a"), { tamper: true }), { trustedKeySets: keyset({ not_after: NOW - 5 }) }, deny(9, "AUTH_KEY_INACTIVE"));
add("pp-11-12", "now >= expiry (step 11) and issued_at beyond the future skew (step 12)", ["expired", "issued-at-implausible"],
  nested({ ...id("b"), issued_at: NOW + 100000, expiry: NOW - 50 }), {}, deny(11, "AUTH_EXPIRED"));

// Single-defect cases (SG-015, SG-020).
add("ps-1", "Artifact is a JSON array, not an object", ["artifact-not-object"],
  [], {}, deny(1, "AUTH_MISSING_FIELD"));
add("ps-3", "auth_id is not NFC-normalized (decomposed e + combining acute)", ["auth-id-noncanonical"],
  nested({ ...base, auth_id: "é".repeat(32) }), {}, deny(3, "AUTH_ID_NONCANONICAL"));
add("ps-16", "Valid artifact whose auth_id is already in the consumed set", ["replayed"],
  nested(base), { consumedAuthIds: ["f".repeat(64)] }, deny(16, "AUTH_REPLAY"));
add("ps-now-eq-expiry", "now equals expiry", ["expired-at-boundary"],
  nested({ ...id("5"), expiry: NOW }), {}, deny(11, "AUTH_EXPIRED"));

// Flat signature shape (G-16).
add("pf-alias-differs", "Flat shape: expiry valid, expires_at present and different", ["expires-at-differs"],
  flat(base, { extra: { expires_at: base.expiry + 1 } }), {}, deny(5, "AUTH_SIGNATURE_INVALID"));
const { expiry: _omitExpiry, ...flatNoExpiry } = base;
add("pf-expires-at-only", "Flat shape: expires_at only, no expiry", ["expiry-absent"],
  flat(flatNoExpiry, { extra: { expires_at: base.expiry } }), {}, deny(5, "AUTH_MISSING_FIELD"));
add("pf-alias-equal", "Flat shape: expires_at equal to expiry", [],
  flat(base, { extra: { expires_at: base.expiry } }), {}, allow);

const out = JSON.stringify({
  version: 1,
  note: "TEST KEY ONLY - never funded. Step-pair precedence corpus (#448). expected.determining_code is the code of the first failing step of verification-v1.md §5 (expected.step); a null determining_code with status \"ok\" is an accepted artifact. Conformance compares the verdict and the determining code only (verification-v1.md §9.1). options are merged over verifier_options; a null value removes the option. consumedAuthIds is the consumed auth_id set used by step 16 (ps-16); it is named consumedAuthIds, not consumed_auth_ids, to match verifyAuthorization.",
  verifier_options: {
    now: NOW, mode: "strict", requireSignatureVerification: true,
    expectedIssuer: ISSUER, expectedAudience: "merchant-gateway",
    trustedKeySets: keyset(),
  },
  vectors,
}, null, 2) + "\n";

if (process.argv.includes("--write")) {
  writeFileSync(CORPUS, out);
  console.error(`wrote ${CORPUS}`);
} else if (process.argv.includes("--check")) {
  let committed = null;
  try { committed = readFileSync(CORPUS, "utf8"); } catch { /* missing corpus is drift */ }
  if (committed !== out) {
    console.error("authorization-precedence-pairs-v1.json drifts from the generator; run with --write");
    process.exit(1);
  }
  console.error("authorization-precedence-pairs-v1.json matches the generator");
} else {
  process.stdout.write(out);
}
