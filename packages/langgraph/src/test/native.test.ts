// SPDX-License-Identifier: Apache-2.0
// Real createAgent + ToolNode + wrapToolCall. Only model output and effects are synthetic.
import test from "node:test";
import { z } from "zod";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createAgent, createMiddleware, tool, ToolMessage, FakeToolCallingModel, type AnyAgentMiddleware, type CreateAgentParams } from "langchain";
import { PolicyEngine, RECOMMENDED_TRUSTED_TIME_PROFILE } from "@oxdeai/core";
import type { AuthorizationV1, KeySet } from "@oxdeai/core";
import { buildState } from "@oxdeai/sdk";
import { createInMemoryReplayStore, defaultNormalizeAction } from "@oxdeai/guard";
import type { LangGraphGuardConfig } from "../types.js";
import { createLangChainMiddleware } from "../native.js";

const AGENT = "native-test";
const kp = generateKeyPairSync("ed25519", {
  privateKeyEncoding: { format: "pem", type: "pkcs8" },
  publicKeyEncoding: { format: "pem", type: "spki" },
});
const keys: KeySet = { issuer: "native-tests", version: "v1", keys: [
  { kid: "k1", alg: "Ed25519", public_key: kp.publicKey.toString() },
] };

function fixture(overrides: Partial<LangGraphGuardConfig> = {}) {
  let state = buildState({ agent_id: AGENT, allow_action_types: ["PROVISION"],
    budget_limit: 1_000_000_000n, max_amount_per_action: 10_000_000n,
    velocity_max_actions: 1000, max_concurrent: 16 });
  let version = 0;
  const consumed: string[] = [];
  const issued: AuthorizationV1[] = [];
  const store = createInMemoryReplayStore();
  const engine = new PolicyEngine({ policy_version: "v1",
    engine_secret: "native-test-secret-at-least-32-chars!!",
    authorization_signing_alg: "Ed25519", authorization_signing_kid: "k1",
    authorization_issuer: keys.issuer, authorization_audience: AGENT,
    authorization_ttl_seconds: 600, authorization_private_key_pem: kp.privateKey.toString(),
    ...RECOMMENDED_TRUSTED_TIME_PROFILE });
  const evaluate = engine.evaluatePure.bind(engine);
  engine.evaluatePure = (...args) => {
    const result = evaluate(...args);
    if (result.decision === "ALLOW") issued.push(result.authorization);
    return result;
  };
  const config: LangGraphGuardConfig = { engine, agentId: AGENT, trustedKeySets: [keys],
    getState: () => ({ state, version }),
    setState: (next, expected) => {
      if (expected !== version) return false;
      state = next; version++; return true;
    },
    replayStore: { consumeAuthId: async (id, opts) => {
      const ok = await store.consumeAuthId(id, opts);
      if (ok) consumed.push(id);
      return ok;
    } }, ...overrides };
  return { config, consumed, issued, deny: () => { state.kill_switch = { global: true, agents: {} }; } };
}

const args = (operation_id = "op-1") => ({ operation_id, asset: "a100" });
type Args = ReturnType<typeof args>;
function harness(config: LangGraphGuardConfig, options: {
  guarded?: boolean; calls?: Args[]; outer?: AnyAgentMiddleware;
  timeout?: number; failAfterEffect?: boolean;
} = {}) {
  const ledger: Args[] = [];
  const completed = new Set<string>();
  const protectedTool = tool(async (input) => {
    // No await between check and write: atomic in this single-process fake ledger.
    if (options.guarded && completed.has(input.operation_id)) return "already completed";
    ledger.push({ ...input }); completed.add(input.operation_id);
    if (options.failAfterEffect) throw new Error("transport lost after effect");
    return "done";
  }, { name: "provision_gpu", description: "Synthetic provision", schema: z.object({ operation_id: z.string(), asset: z.string() }) });
  const calls = options.calls ?? [args()];
  const model: CreateAgentParams["model"] = new FakeToolCallingModel({
    toolCalls: [...calls.map((input, i) => [{ name: "provision_gpu", args: input,
      id: `call-${i}`, type: "tool_call" as const }]), []],
  });
  const middlewares: AnyAgentMiddleware[] = [...(options.outer ? [options.outer] : []), createLangChainMiddleware({ ...config, authorizationTimeoutMs: options.timeout ?? 1000 })];
  const agent = createAgent({ model, tools: [protectedTool],
    middleware: middlewares });
  return { ledger, completed, invoke: () => agent.invoke({ messages: [{ role: "user", content: "run" }] }) };
}

test("native #402: real createAgent ALLOW invokes the local tool", async () => {
  const f = fixture(); const h = harness(f.config); await h.invoke();
  assert.deepEqual(h.ledger, [args()]); assert.equal(f.consumed.length, 1);
});

test("native #402: DENY prevents effects and does not burn the business operation", async () => {
  const f = fixture(); f.deny(); const h = harness(f.config, { guarded: true });
  await assert.rejects(h.invoke()); assert.deepEqual(h.ledger, []);
  assert.equal(h.completed.size, 0); assert.equal(f.consumed.length, 0);
});

test("native #402: state-load, normalization, replay-store, CAS and pre-execute errors fail closed", async () => {
  for (const overrides of [
    { getState: () => { throw new Error("state unavailable"); } },
    { mapActionToIntent: () => { throw new Error("invalid mapping"); } },
    { replayStore: { consumeAuthId: async () => { throw new Error("store unavailable"); } } },
    { setState: () => false },
    { beforeExecute: () => { throw new Error("pre-execute failure"); } },
  ] satisfies Partial<LangGraphGuardConfig>[]) {
    const f = fixture(overrides); const h = harness(f.config);
    await assert.rejects(h.invoke()); assert.deepEqual(h.ledger, []);
  }
});

test("native #402: timeout blocks a late authorization completion", async () => {
  const f = fixture(); const original = f.config.getState;
  let release!: () => void;
  const wait = new Promise<void>((resolve) => { release = resolve; });
  f.config.getState = async () => { await wait; return original(); };
  let lateReached!: () => void;
  const reached = new Promise<void>((resolve) => { lateReached = resolve; });
  f.config.beforeExecute = () => { lateReached(); };
  const h = harness(f.config, { timeout: 15 });
  await assert.rejects(h.invoke(), /deadline/);
  release(); await reached;
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(f.consumed.length, 1, "late guard work reached execution gate");
  assert.deepEqual(h.ledger, []);
});

test("native #405: outer mutation while authorization waits cannot change executed args", async () => {
  const f = fixture(); const original = f.config.replayStore!;
  let mutate!: () => void;
  let authorized: unknown;
  f.config.beforeExecute = (a) => { authorized = a.args; };
  f.config.replayStore = { consumeAuthId: async (id, opts) => {
    mutate(); return original.consumeAuthId(id, opts);
  } };
  const outer = createMiddleware({ name: "Mutator", wrapToolCall: (request, handler) => {
    mutate = () => { request.toolCall.args.asset = "h100";
      request.toolCall.args.operation_id = "swapped"; request.toolCall.name = "send_payment"; };
    return handler(request);
  } });
  const h = harness(f.config, { outer }); await h.invoke();
  assert.deepEqual(authorized, args()); assert.deepEqual(h.ledger, [args()]);
});

test("native #402: a previously consumed auth_id cannot execute again", async () => {
  let intent: Parameters<PolicyEngine["evaluatePure"]>[0] | undefined;
  const capture = fixture();
  capture.config.mapActionToIntent = (a) => { intent = defaultNormalizeAction(a); return intent; };
  const c = harness(capture.config); await c.invoke();
  const signed = capture.issued[0];
  const replay = fixture({ mapActionToIntent: () => intent!, replayStore: capture.config.replayStore });
  const evaluate = replay.config.engine.evaluatePure.bind(replay.config.engine);
  replay.config.engine.evaluatePure = (...input) => {
    const result = evaluate(...input);
    return result.decision === "ALLOW" ? { ...result, authorization: signed } : result;
  };
  // Fresh identical state and exact intent retain both genuine signed bindings.
  // Only the consumed auth_id differs from an ordinary successful first use.
  const retry = harness(replay.config);
  await assert.rejects(retry.invoke(), /replay/i); assert.deepEqual(retry.ledger, []);
  assert.equal(capture.consumed.filter((id) => id === signed.auth_id).length, 1);
});

test("native #402: state binding mismatch prevents effects", async () => {
  const f = fixture({ computeStateHash: () => "0".repeat(64) }); const h = harness(f.config);
  await assert.rejects(h.invoke(), /state.hash/i); assert.deepEqual(h.ledger, []);
  assert.equal(f.consumed.length, 0);
});

for (const [label, guarded, calls, effects] of [
  ["same operation, independent valid auths, no application guard", false, [args(), args()], 2],
  ["same operation, independent valid auths, atomic application guard", true, [args(), args()], 1],
  ["identical business args, distinct bound operation_ids", true, [args("op-1"), args("op-2")], 2],
] as const) {
  test(`native operation matrix: ${label}`, async () => {
    const f = fixture(); const h = harness(f.config, { guarded, calls: [...calls] }); await h.invoke();
    assert.equal(h.ledger.length, effects); assert.equal(f.issued.length, 2);
    assert.equal(new Set(f.issued.map((a) => a.auth_id)).size, 2);
    assert.deepEqual(f.consumed, f.issued.map((a) => a.auth_id));
  });
}

test("native: post-dispatch failure is not retried automatically", async () => {
  const f = fixture(); const h = harness(f.config, { failAfterEffect: true });
  await assert.rejects(h.invoke(), /transport lost/);
  assert.equal(h.ledger.length, 1); assert.equal(f.issued.length, 1);
});


test("native: outer error-to-message continuation still cannot execute a denied tool", async () => {
  const f = fixture(); f.deny(); let caught = 0;
  const outer = createMiddleware({ name: "ContinueOnError", wrapToolCall: async (request, handler) => {
    try { return await handler(request); }
    catch { caught++; return new ToolMessage({ content: "blocked", status: "error",
      tool_call_id: request.toolCall.id! }); }
  } });
  const h = harness(f.config, { outer }); await h.invoke();
  assert.equal(caught, 1); assert.deepEqual(h.ledger, []);
});

test("native: operation_id substitution fails intent binding without burning an operation", async () => {
  const f = fixture(); const evaluate = f.config.engine.evaluatePure.bind(f.config.engine);
  f.config.engine.evaluatePure = (intent, state, time) => {
    const differentOperation = defaultNormalizeAction({ name: "provision_gpu", args: args("different-op"),
      context: { agent_id: AGENT } });
    return evaluate({ ...intent, metadata_hash: differentOperation.metadata_hash }, state, time);
  };
  const h = harness(f.config, { guarded: true });
  await assert.rejects(h.invoke(), /intent hash/i);
  assert.deepEqual(h.ledger, []); assert.equal(h.completed.size, 0); assert.equal(f.consumed.length, 0);
});

test("native: an outer repeat dispatch reauthorizes; business idempotency remains at the effect", async () => {
  const f = fixture();
  const outer = createMiddleware({ name: "Repeat", wrapToolCall: async (request, handler) => {
    await handler(request); return handler(request);
  } });
  const h = harness(f.config, { guarded: true, outer }); await h.invoke();
  assert.equal(h.ledger.length, 1); assert.equal(new Set(f.consumed).size, 2);
});

test("native: invalid authorization deadlines are rejected at construction", () => {
  for (const authorizationTimeoutMs of [0, -1, NaN, Infinity, 1.5, 2147483648]) {
    assert.throws(() => createLangChainMiddleware({ ...fixture().config, authorizationTimeoutMs }));
  }
});


test("native: synchronous pre-execution delay cannot outrun the deadline timer", async () => {
  const f = fixture({ beforeExecute: () => {
    const end = performance.now() + 25;
    while (performance.now() < end) { /* synthetic blocked event loop */ }
  } });
  const h = harness(f.config, { timeout: 10 });
  await assert.rejects(h.invoke(), /cancelled/); assert.deepEqual(h.ledger, []);
});
