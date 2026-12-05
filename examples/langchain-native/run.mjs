// SPDX-License-Identifier: Apache-2.0
// Offline synthetic demo: real agent/middleware, fake model and local ledger.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createAgent, FakeToolCallingModel, tool } from "langchain";
import { z } from "zod";
import { PolicyEngine, RECOMMENDED_TRUSTED_TIME_PROFILE } from "@oxdeai/core";
import { buildState } from "@oxdeai/sdk";
import { createLangChainMiddleware } from "@oxdeai/langgraph/native";

const kp = generateKeyPairSync("ed25519", {
  privateKeyEncoding: { format: "pem", type: "pkcs8" },
  publicKeyEncoding: { format: "pem", type: "spki" },
});
const agentId = "native-demo";
const keyset = { issuer: "demo-only", version: "v1", keys: [
  { kid: "k1", alg: "Ed25519", public_key: kp.publicKey },
] };
const engine = new PolicyEngine({ policy_version: "v1",
  engine_secret: "demo-only-secret-not-for-production-123",
  authorization_signing_alg: "Ed25519", authorization_signing_kid: "k1",
  authorization_issuer: keyset.issuer, authorization_audience: agentId,
  authorization_ttl_seconds: 600, authorization_private_key_pem: kp.privateKey,
  ...RECOMMENDED_TRUSTED_TIME_PROFILE });
let state = buildState({ agent_id: agentId, allow_action_types: ["PROVISION"],
  budget_limit: 1_000_000_000n, max_amount_per_action: 10_000_000n,
  velocity_max_actions: 1000, max_concurrent: 16 });
let version = 0;
const authorized = [];
const middleware = createLangChainMiddleware({ engine, agentId, trustedKeySets: [keyset],
  getState: () => ({ state, version }),
  setState: (next, expected) => {
    if (expected !== version) return false;
    state = next; version++; return true;
  },
  onDecision: ({ authorization }) => { if (authorization) authorized.push(authorization.auth_id); },
});
const ledger = new Map();
const provision = tool(async ({ operation_id, asset }) => {
  // Atomic only in this local single-process demo. A real service needs a DB
  // unique constraint/transaction or downstream idempotency key at the effect.
  if (ledger.has(operation_id)) return "already completed";
  ledger.set(operation_id, asset);
  return "provisioned";
}, { name: "provision_gpu", description: "Demo provision", schema: z.object({
  operation_id: z.string(), asset: z.string(),
}) });
function agentFor(operations) {
  return createAgent({ model: new FakeToolCallingModel({ toolCalls: [
    ...operations.map((operation_id, i) => [{ name: "provision_gpu",
      args: { operation_id, asset: "a100" }, id: `call-${i}` }]), [],
  ] }), tools: [provision], middleware: [middleware] });
}
await agentFor(["op-1", "op-1", "op-2"]).invoke({ messages: [{ role: "user", content: "demo" }] });
assert.equal(ledger.size, 2);
assert.equal(new Set(authorized).size, 3);
state.kill_switch = { global: true, agents: {} };
await assert.rejects(agentFor(["denied-op"]).invoke({ messages: [{ role: "user", content: "deny" }] }));
assert.equal(ledger.has("denied-op"), false);
console.log(JSON.stringify({ authorizations: authorized.length, effects: [...ledger], deniedEffect: false }, null, 2));
