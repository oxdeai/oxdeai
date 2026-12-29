// SPDX-License-Identifier: Apache-2.0
// Real Runner, function tool, guardrail and PolicyEngine. Only the model and effects are local fixtures.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import {
  Agent, Runner, RunContext, defineToolInputGuardrail, tool, ToolGuardrailFunctionOutputFactory as verdict,
  ToolCallError, ToolInputGuardrailTripwireTriggered, Usage, setTracingDisabled,
  type Model, type ModelRequest, type Tool,
} from "@openai/agents";
import { z } from "zod";
import {
  PolicyEngine, RECOMMENDED_TRUSTED_TIME_PROFILE, type AuthorizationV1, type Intent, type KeySet,
} from "@oxdeai/core";
import { createInMemoryReplayStore, type GuardBoundaryAuditEvent, type GuardDecisionRecord } from "@oxdeai/guard";
import { buildState } from "@oxdeai/sdk";
import { createGuardedTool, type NativeGuardConfig } from "../native.js";

setTracingDisabled(true);
const AGENT = "native-test";
const key = generateKeyPairSync("ed25519", {
  privateKeyEncoding: { format: "pem", type: "pkcs8" },
  publicKeyEncoding: { format: "pem", type: "spki" },
});
const keys: KeySet = { issuer: "native-tests", version: "v1", keys: [
  { kid: "local", alg: "Ed25519", public_key: key.publicKey },
] };

function fixture(overrides: Partial<NativeGuardConfig> = {}) {
  let state = buildState({ agent_id: AGENT, budget_limit: 2_000_000n });
  let version = 0;
  const consumed: string[] = [];
  const issued: AuthorizationV1[] = [];
  const intents: Intent[] = [];
  const decisions: GuardDecisionRecord[] = [];
  const events: GuardBoundaryAuditEvent[] = [];
  const store = createInMemoryReplayStore();
  const engine = new PolicyEngine({
    policy_version: "v1", engine_secret: "native-tests-only-ephemeral-engine-secret",
    authorization_signing_alg: "Ed25519", authorization_signing_kid: "local",
    authorization_issuer: keys.issuer, authorization_audience: AGENT,
    authorization_ttl_seconds: 600, authorization_private_key_pem: key.privateKey,
    ...RECOMMENDED_TRUSTED_TIME_PROFILE,
  });
  const evaluate = engine.evaluatePure.bind(engine);
  engine.evaluatePure = (...args) => {
    intents.push(args[0]);
    const result = evaluate(...args);
    if (result.decision === "ALLOW") issued.push(result.authorization);
    return result;
  };
  const config: NativeGuardConfig = {
    engine, agentId: AGENT, trustedKeySets: [keys],
    getState: () => ({ state, version }),
    setState(next, expected) {
      if (version !== expected) return false;
      state = next;
      version++;
      return true;
    },
    replayStore: { async consumeAuthId(id, options) {
      const ok = await store.consumeAuthId(id, options);
      if (ok) consumed.push(id);
      return ok;
    } },
    onDecision: d => { decisions.push(d); },
    onBoundaryEvent: e => { events.push(e); },
    ...overrides,
  };
  return {
    config, consumed, issued, intents, decisions, events,
    deny: () => { state.kill_switch.global = true; },
    spent: () => state.budget.spent_in_period[AGENT],
    version: () => version,
  };
}

const parameters = z.object({ label: z.string() });
const raw = '{ "label" : "alpha" }';
const call = (callId = "id_01", args = raw, name = "provision_label") => ({
  type: "function_call" as const, callId, name, arguments: args, status: "completed" as const,
});

function harness(config: NativeGuardConfig, options: {
  calls?: ReturnType<typeof call>[];
  extras?: Tool[];
  failAfterEffect?: boolean;
  parameters?: typeof parameters;
} = {}) {
  const ledger: z.infer<typeof parameters>[] = [];
  const requests: ModelRequest[] = [];
  const local = createGuardedTool(config, {
    name: "provision_label", description: "Record a synthetic label",
    parameters: options.parameters ?? parameters, estimatedCost: 1,
    async execute(args) {
      ledger.push(args);
      if (options.failAfterEffect) throw new Error("transport lost after effect");
      return "recorded";
    },
  });
  const model: Model = {
    async getResponse(request) {
      requests.push(request);
      assert.ok(requests.length <= 2, "unexpected model turn");
      return { usage: new Usage(), output: requests.length === 1 ? options.calls ?? [call()] : [
        { type: "message", role: "assistant", status: "completed",
          content: [{ type: "output_text", text: "done" }] },
      ] };
    },
    async *getStreamedResponse() { throw new Error("unexpected streaming request"); },
  };
  const agent = new Agent({ name: "Local", model, tools: [local, ...(options.extras ?? [])] });
  const runner = new Runner({ tracingDisabled: true });
  return {
    agent, runner, local, ledger, requests,
    invoke: (signal?: AbortSignal) => runner.run(agent, "use the local tool", { signal }),
  };
}

function tripwire(error: unknown) {
  assert.ok(error instanceof ToolCallError);
  assert.ok(error.error instanceof ToolInputGuardrailTripwireTriggered);
  assert.equal(error.error.result.output.behavior.type, "throwException");
  return true;
}

test("native ALLOW binds the SDK callId and executes once with the frozen verified args", async () => {
  const f = fixture();
  const h = harness(f.config);
  const result = await h.invoke();
  assert.equal(result.finalOutput, "done");
  assert.deepEqual(result.toolInputGuardrailResults.map(r => r.output.behavior.type), ["allow"]);
  assert.deepEqual(h.ledger, [{ label: "alpha" }]);
  assert.ok(Object.isFrozen(h.ledger[0]));
  assert.equal(h.ledger[0], f.decisions[0].action.args);
  assert.equal(f.intents[0].intent_id, "id_01");
  assert.equal(f.intents[0].agent_id, AGENT);
  assert.deepEqual(f.consumed, [f.issued[0].auth_id]);
  assert.equal(f.spent(), 1_000_000n);
});

async function expectDenial(h: ReturnType<typeof harness>) {
  const result = await h.invoke();
  assert.equal(result.finalOutput, "done");
  assert.equal(result.toolInputGuardrailResults.length, 1);
  const { behavior } = result.toolInputGuardrailResults[0].output;
  assert.equal(behavior.type, "rejectContent");
  assert.ok(behavior.message.length > 0);
  assert.ok(JSON.stringify(h.requests[1].input).includes(JSON.stringify(behavior.message)));
  assert.deepEqual(h.ledger, []);
}

test("native DENY returns rejectContent for a global kill switch", async () => {
  const f = fixture();
  f.deny();
  await expectDenial(harness(f.config));
  assert.ok(f.decisions[0].reasons?.includes("KILL_SWITCH"));
  assert.equal(f.issued.length, 0);
  assert.equal(f.version(), 0);
});

test("native budget DENY returns rejectContent after two one-unit effects", async () => {
  const f = fixture();
  for (const id of ["first", "second"]) {
    const h = harness(f.config, { calls: [call(id)] });
    await h.invoke();
    assert.equal(h.ledger.length, 1);
  }
  await expectDenial(harness(f.config, { calls: [call("third")] }));
  assert.deepEqual(f.decisions.map(d => d.decision), ["ALLOW", "ALLOW", "DENY"]);
  assert.ok(f.decisions[2].reasons?.includes("BUDGET_EXCEEDED"));
  assert.equal(f.consumed.length, 2);
  assert.equal(f.spent(), 2_000_000n);
  assert.equal(f.version(), 2);
});

for (const [stage, failure, inject] of [
  ["STATE_LOAD", "UNCLASSIFIED", c => { c.getState = () => { throw new Error("state unavailable"); }; }],
  ["POLICY_EVALUATION", "ENGINE_FAILURE", c => {
    c.engine.evaluatePure = () => { throw new Error("engine unavailable"); };
  }],
  ["AUTHORIZATION_VERIFICATION", "STATE_HASH_MISMATCH", c => { c.computeStateHash = () => "0".repeat(64); }],
  ["REPLAY", "REPLAY_STORE_UNAVAILABLE", c => {
    c.replayStore = { async consumeAuthId() { throw new Error("store unavailable"); } };
  }],
  ["STATE_COMMIT", "CAS_CONFLICT", c => { c.setState = () => false; }],
  ["EXECUTION_GATE", "UNCLASSIFIED", c => { c.beforeExecute = () => { throw new Error("stop"); }; }],
] satisfies [GuardBoundaryAuditEvent["stage"], GuardBoundaryAuditEvent["boundaryFailure"], (c: NativeGuardConfig) => void][]) {
  test(`native ${stage} error trips the SDK guardrail before the effect`, async () => {
    const f = fixture();
    inject(f.config);
    const h = harness(f.config);
    await assert.rejects(h.invoke(), tripwire);
    assert.deepEqual(h.ledger, []);
    assert.equal(h.requests.length, 1);
    assert.equal(f.events.length, 1);
    assert.equal(f.events[0].stage, stage);
    assert.equal(f.events[0].boundaryFailure, failure);
    assert.equal(f.consumed.length, stage === "STATE_COMMIT" || stage === "EXECUTION_GATE" ? 1 : 0);
    assert.equal(f.spent(), stage === "EXECUTION_GATE" ? 1_000_000n : 0n);
  });
}

test("native replay of a consumed signed authorization cannot repeat the effect", async () => {
  const first = fixture();
  const original = harness(first.config);
  await original.invoke();
  const [signed] = first.issued;
  assert.ok(signed.signature);
  assert.deepEqual(first.consumed, [signed.auth_id]);

  // Start from identical state. Reproduce only the generated fields of the
  // first intent so the original signature and both bindings remain valid.
  const retry = fixture({ replayStore: first.config.replayStore });
  const evaluate = retry.config.engine.evaluatePure.bind(retry.config.engine);
  retry.config.engine.evaluatePure = (intent, ...rest) => {
    intent.nonce = first.intents[0].nonce;
    intent.timestamp = first.intents[0].timestamp;
    const result = evaluate(intent, ...rest);
    return result.decision === "ALLOW" ? { ...result, authorization: signed } : result;
  };
  const repeated = harness(retry.config);
  await assert.rejects(repeated.invoke(), tripwire);
  assert.deepEqual(retry.intents[0], first.intents[0]);
  assert.equal(retry.events[0].boundaryFailure, "AUTHORIZATION_REPLAY");
  assert.equal(retry.version(), 0);
  assert.deepEqual(first.consumed, [signed.auth_id]);
  assert.equal(original.ledger.length, 1);
  assert.deepEqual(repeated.ledger, []);
});

test("native #403: bind exact wire bytes, even when two JSON values compare equal", async () => {
  const bodies = [raw, JSON.stringify({ label: "alpha" })];
  const hashes = [];
  for (const body of bodies) {
    const f = fixture();
    const h = harness(f.config, { calls: [call("wire", body)] });
    await h.invoke();
    assert.deepEqual(h.ledger, [{ label: "alpha" }]);
    assert.equal(f.intents.length, 1);
    assert.equal(f.intents[0].metadata_hash, createHash("sha256").update(body).digest("hex"));
    hashes.push(f.intents[0].metadata_hash);
  }
  assert.notEqual(hashes[0], hashes[1]);
});

test("native #402: a change between the guardrail and invocation blocks the effect", async () => {
  for (const change of [{ arguments: '{"label":"beta"}' }, { arguments: '{"label":"alpha"}' },
                        { callId: "changed" }, { name: "other_tool" }]) {
    const f = fixture();
    const h = harness(f.config);
    h.agent.on("agent_tool_start", (_ctx, _tool, { toolCall }) => {
      assert.equal(f.version(), 1);
      assert.equal(f.decisions.length, 0);
      Object.assign(toolCall, change);
    });
    await assert.rejects(h.invoke(), /authorization missing, expired or does not match/);
    assert.equal(h.ledger.length, 0);
    assert.equal(f.decisions.length, 0);
    assert.equal(f.events[0].stage, "EXECUTION_GATE");
    assert.equal(f.events[0].stateCommitted, true);
  }
});

test("native: reject schema changes before spending or executing", async () => {
  const f = fixture();
  const h = harness(f.config, {
    parameters: z.object({ label: z.string().trim() }),
    calls: [call("whitespace", '{"label":" alpha "}')]
  });
  await assert.rejects(h.invoke(), tripwire);
  assert.equal(f.version(), 0);
  assert.equal(f.issued.length, 0);
  assert.deepEqual(h.ledger, []);
});

// Delay a real backend callback, let the SDK observe the deadline, then
// release it. Waiting for the final boundary event rules out a late effect.
for (const stage of ["state load", "replay store"]) {
  test(`native #402: timeout during ${stage} blocks late dispatch`, { timeout: 5000 }, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    let enter!: () => void, release!: () => void;
    const started = new Promise<void>(resolve => { enter = resolve; });
    const paused = new Promise<void>(resolve => { release = resolve; });
    let observed!: (event: GuardBoundaryAuditEvent) => void;
    const finished = new Promise<GuardBoundaryAuditEvent>(resolve => { observed = resolve; });
    const f = fixture({ onBoundaryEvent: observed });
    if (stage === "state load") {
      const read = f.config.getState;
      f.config.getState = async () => { enter(); await paused; return read(); };
    } else {
      const store = f.config.replayStore;
      f.config.replayStore = { async consumeAuthId(id, opts) {
        enter();
        await paused;
        return store.consumeAuthId(id, opts);
      } };
    }
    const h = harness(f.config);
    const rejected = assert.rejects(h.invoke(), tripwire);
    await started;
    t.mock.timers.tick(10_001);
    await rejected;
    release();
    const event = await finished;
    assert.equal(event.stage, stage === "state load" ? "NORMALIZATION" : "STATE_COMMIT");
    assert.equal(event.authorizationConsumed, stage === "replay store");
    assert.equal(event.stateCommitted, false);
    assert.equal(f.version(), 0);
    assert.deepEqual(h.ledger, []);
    assert.equal(f.decisions.length, 0);
  });
}

test("native: the dispatch deadline applies even when the timer cannot run", async (t) => {
  const f = fixture({ authorizationTimeoutMs: 1000 });
  const h = harness(f.config);
  const clock = t.mock.method(performance, "now", performance.now.bind(performance));
  try {
    h.agent.on("agent_tool_start", () => {
      const later = performance.now() + 2000;
      clock.mock.mockImplementation(() => later);
    });
    await assert.rejects(h.invoke(), /authorization missing, expired or does not match/);
    assert.deepEqual(h.ledger, []);
    assert.equal(f.events[0].stage, "EXECUTION_GATE");
  } finally { clock.mock.restore(); }
});

for (const stop of ["later guardrail", "SDK cancellation"]) {
  test(`native: ${stop} stops dispatch after reservation`, { timeout: 5000 }, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    let observed!: (event: GuardBoundaryAuditEvent) => void;
    const finished = new Promise<GuardBoundaryAuditEvent>(resolve => { observed = resolve; });
    const f = fixture({ onBoundaryEvent: observed });
    const h = harness(f.config);
    if (stop === "later guardrail") {
      h.local.inputGuardrails!.push(defineToolInputGuardrail({
        name: "stop", async run() { return verdict.rejectContent("fixture stopped"); },
      }));
      await h.invoke();
      assert.match(JSON.stringify(h.requests[1].input), /fixture stopped/);
    } else {
      const controller = new AbortController();
      h.agent.on("agent_tool_start", () => { controller.abort(); });
      await assert.rejects(h.invoke(controller.signal), err => err === controller.signal.reason);
      assert.equal(controller.signal.aborted, true);
    }
    // Reap the unclaimed handoff without relying on a referenced Node timer.
    t.mock.timers.tick(10_001);
    const event = await finished;
    assert.equal(event.stage, "EXECUTION_GATE");
    assert.equal(event.stateCommitted, true);
    assert.equal(f.consumed.length, 1);
    assert.equal(f.spent(), 1_000_000n);
    assert.deepEqual(f.decisions, []);
    assert.deepEqual(h.ledger, []);
  });
}

test("native: two calls using the same version allow one state commit", async () => {
  const f = fixture();
  const initial = await f.config.getState();
  f.config.getState = () => initial;
  const h = harness(f.config, { calls: [call("one"), call("two")] });
  // The SDK may cancel a sibling when one fails. Neither outcome allows a second write.
  await assert.rejects(h.invoke(), tripwire);
  assert.equal(f.version(), 1);
  assert.equal(f.spent(), 1_000_000n);
  assert.ok(h.ledger.length <= 1);
  assert.ok(f.events.some(e => e.boundaryFailure === "CAS_CONFLICT"));
});

test("native: direct invocation without a guardrail decision cannot reach the handler", async () => {
  const f = fixture();
  const h = harness(f.config);
  await assert.rejects(h.local.invoke(new RunContext(), raw, { toolCall: call() }), /authorization missing/);
  assert.equal(f.version(), 0);
  assert.deepEqual(h.ledger, []);
});

test("native: failure after an effect is propagated once, without retry or reauthorization", async () => {
  const f = fixture();
  const h = harness(f.config, { failAfterEffect: true });
  await assert.rejects(h.invoke(), /transport lost after effect/);
  assert.deepEqual(h.ledger, [{ label: "alpha" }]);
  assert.equal(f.intents.length, 1);
  assert.equal(f.consumed.length, 1);
});

test("native #402: an unrelated local tool is outside this registration", async () => {
  const f = fixture();
  f.deny();
  const other: string[] = [];
  const read = tool({ name: "read_label", description: "Read a synthetic label", parameters,
    async execute(args) { other.push(args.label); return "read"; } });
  const h = harness(f.config, { extras: [read], calls: [call(), call("two", raw, read.name)] });
  await h.invoke();
  assert.deepEqual(h.ledger, []);
  assert.deepEqual(other, ["alpha"]);
  assert.equal(f.decisions.length, 1);
  assert.equal(f.decisions[0].decision, "DENY");
});

test("native: reject invalid authorization deadlines and missing replay storage", () => {
  const { config } = fixture();
  for (const authorizationTimeoutMs of [0, -1, 0.5, NaN, Infinity, 2 ** 31]) {
    assert.throws(() => harness({ ...config, authorizationTimeoutMs }), RangeError);
  }
  assert.throws(() => harness({ ...config, replayStore: undefined! }), /replayStore/);
});

test("native: signed authorization expiry is enforced again at dispatch", async (t) => {
  const f = fixture();
  const h = harness(f.config);
  h.agent.on("agent_tool_start", () => {
    const expiredAt = f.issued[0].expiry * 1000;
    t.mock.method(Date, "now", () => expiredAt);
  });
  await assert.rejects(h.invoke(), /authorization missing, expired or does not match/);
  assert.deepEqual(h.ledger, []);
  assert.equal(f.events[0].stage, "EXECUTION_GATE");
});

test("native #403: a later SDK input guardrail cannot transform the authorized parameters", async () => {
  const f = fixture();
  const h = harness(f.config);
  h.local.inputGuardrails!.push(defineToolInputGuardrail({
    name: "format label",
    async run({ toolCall }) {
      assert.equal(f.issued.length, 1);
      toolCall.arguments = JSON.stringify({ label: "ALPHA" });
      return verdict.allow();
    },
  }));
  await assert.rejects(h.invoke(), /authorization missing, expired or does not match/);
  assert.equal(f.events[0].stage, "EXECUTION_GATE");
  assert.equal(f.events[0].stateCommitted, true);
  assert.deepEqual(h.ledger, []);
  assert.deepEqual(f.decisions, []);
});
