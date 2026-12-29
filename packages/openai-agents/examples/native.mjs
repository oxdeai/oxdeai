// SPDX-License-Identifier: Apache-2.0
// From the workspace root after building dependencies, run
// pnpm --filter @oxdeai/openai-agents example:native
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { Agent, Runner, Usage, setTracingDisabled } from "@openai/agents";
import { PolicyEngine, RECOMMENDED_TRUSTED_TIME_PROFILE } from "@oxdeai/core";
import { createInMemoryReplayStore } from "@oxdeai/guard";
import { createGuardedTool } from "@oxdeai/openai-agents/native";
import { buildState } from "@oxdeai/sdk";
import { z } from "zod";

setTracingDisabled(true);

// The signing keys, replay store and budget live only for this process.
const agentId = "label-demo";
const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
  privateKeyEncoding: { format: "pem", type: "pkcs8" },
  publicKeyEncoding: { format: "pem", type: "spki" },
});
const engine = new PolicyEngine({
  ...RECOMMENDED_TRUSTED_TIME_PROFILE,
  policy_version: "v1",
  engine_secret: randomBytes(32).toString("hex"),
  authorization_signing_alg: "Ed25519",
  authorization_signing_kid: "demo-key",
  authorization_private_key_pem: privateKey,
  authorization_issuer: "local",
  authorization_audience: agentId,
  authorization_ttl_seconds: 600,
});

const oneCredit = 1_000_000n; // Policy amounts use six decimal places.
let state = buildState({ agent_id: agentId, budget_limit: oneCredit });
let version = 0;
const decisions = [];
const config = {
  agentId,
  engine,
  trustedKeySets: [{
    issuer: "local",
    version: "v1",
    keys: [{ kid: "demo-key", alg: "Ed25519", public_key: publicKey }],
  }],
  replayStore: createInMemoryReplayStore(),
  getState: () => ({ state, version }),
  setState(next, expected) {
    if (version !== expected) return false;
    state = next;
    version++;
    return true;
  },
  onDecision(record) {
    decisions.push(record);
  },
};

const labels = [];
const provisionLabel = createGuardedTool(config, {
  name: "provision_label",
  description: "Create a local label for one credit.",
  parameters: z.object({ label: z.string() }),
  estimatedCost: 1,
  async execute({ label }) {
    labels.push(label);
    return `Created ${label}`;
  },
});

// Script one call per model turn so the second sees the committed spend.
const requests = ["alpha", "beta"];
const model = {
  async getResponse() {
    const label = requests.shift();
    const item = label
      ? { type: "function_call", callId: `call_${label}`, name: provisionLabel.name,
          arguments: JSON.stringify({ label }), status: "completed" }
      : { type: "message", role: "assistant", status: "completed",
          content: [{ type: "output_text", text: "Done" }] };
    return { usage: new Usage(), output: [item] };
  },
  async *getStreamedResponse() {
    throw new Error("This example uses non-streaming responses.");
  },
};

const agent = new Agent({ name: agentId, model, tools: [provisionLabel] });
const runner = new Runner({ tracingDisabled: true });
await runner.run(agent, "Create labels alpha and beta.");

assert.deepEqual(decisions.map(d => d.decision), ["ALLOW", "DENY"]);
assert.ok(decisions[1].reasons.includes("BUDGET_EXCEEDED"));
assert.equal(state.budget.spent_in_period[agentId], oneCredit);
assert.equal(version, 1);
assert.deepEqual(labels, ["alpha"]);
console.log(`alpha ALLOW, beta DENY (BUDGET_EXCEEDED), ${labels.length} label created`);
