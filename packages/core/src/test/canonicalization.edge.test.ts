// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalJson, sha256HexFromJson } from "../crypto/hashes.js";

type OkEdgeVector = {
  id: string;
  description: string;
  status: "ok";
  input: unknown;
  expected_canonical_json: string;
  expected_sha256: string;
};

type ErrorEdgeVector = {
  id: string;
  description: string;
  status: "error";
  input: unknown;
  expected_error: string;
};

type EdgeVector = OkEdgeVector | ErrorEdgeVector;

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../../../..");
const corpusPath = resolve(repoRoot, "docs/spec/test-vectors/canonicalization-v1-edge.json");
const vectors = JSON.parse(readFileSync(corpusPath, "utf8")) as EdgeVector[];

for (const v of vectors) {
  test(`canonicalization-v1-edge ${v.id}: ${v.description}`, () => {
    if (v.status === "ok") {
      const actual = canonicalJson(v.input);
      assert.equal(actual, v.expected_canonical_json, `${v.id}: canonical JSON mismatch`);
      const actualHash = createHash("sha256").update(actual, "utf8").digest("hex");
      assert.equal(actualHash, v.expected_sha256, `${v.id}: SHA-256 mismatch`);
      assert.equal(sha256HexFromJson(v.input), v.expected_sha256, `${v.id}: sha256HexFromJson mismatch`);
    } else {
      assert.throws(
        () => canonicalJson(v.input),
        (err: unknown) => err instanceof Error && err.message === v.expected_error,
        `${v.id}: expected error ${v.expected_error}`
      );
    }
  });
}
