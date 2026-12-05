// SPDX-License-Identifier: Apache-2.0
// AuthorizationV1 step-pair precedence (verification-v1.md §5, §9.1; #448).
//
// The committed corpus (docs/spec/test-vectors/authorization-precedence-pairs-v1.json)
// fixes the determining code of two-defect step pairs and of the single-defect
// cases that pin steps 1, 3 and 16. It must be byte-identical to the output of
// its independent generator.
//
// The reference verifier reports the determining code in `primaryReasonCode`
// when `reportPrimaryReasonCode` is set (verification-v1.md §9.1). Every corpus
// case must report its expected determining code; an ALLOW case must report no
// violations and an `ok` status.
import assert from "node:assert/strict";
import test from "node:test";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAuthorization } from "../verification/verifyAuthorization.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../../../..");
const generator = resolve(repoRoot, "scripts/repro/authorization-precedence-pairs-fixtures.mjs");
const corpusPath = resolve(repoRoot, "docs/spec/test-vectors/authorization-precedence-pairs-v1.json");
const committed = readFileSync(corpusPath, "utf8");
const fixtures = JSON.parse(committed);

function optionsFor(v: { options: Record<string, unknown> }) {
  const o: Record<string, unknown> = { ...fixtures.verifier_options };
  for (const [k, x] of Object.entries(v.options)) {
    if (x === null) delete o[k];
    else o[k] = x;
  }
  return o;
}

test("precedence pairs corpus is byte-identical to its independent generator", () => {
  const regenerated = execFileSync(process.execPath, [generator], { encoding: "utf8" });
  assert.equal(regenerated, committed, "run: node scripts/repro/authorization-precedence-pairs-fixtures.mjs --write");
});

for (const v of fixtures.vectors) {
  test(`precedence pair ${v.id}: ${v.description}`, () => {
    const r = verifyAuthorization(structuredClone(v.artifact), { ...optionsFor(v), reportPrimaryReasonCode: true } as never);
    assert.equal(r.status, v.expected.status, JSON.stringify(r.violations));
    if (v.expected.determining_code === null) {
      assert.equal(r.violations.length, 0, JSON.stringify(r.violations));
      return;
    }
    const codes = r.violations.map((x: { code: string }) => x.code);
    assert.ok(codes.includes(v.expected.determining_code), `${v.id}: determining code ${v.expected.determining_code} missing from ${codes.join(",")}`);
    assert.equal(r.primaryReasonCode, v.expected.determining_code, `${v.id}: primaryReasonCode`);
  });
}
