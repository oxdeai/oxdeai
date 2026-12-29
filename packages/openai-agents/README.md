# @oxdeai/openai-agents

The root entry point maps an application-supplied call to `@oxdeai/guard` and
has no SDK runtime dependency. For local functions in the OpenAI Agents SDK,
register a tool from the optional `@oxdeai/openai-agents/native` entry point.

## Native local function tools

Tested with `@openai/agents@0.25.0` and `zod@4.6.7`. Install both peers in
the application using the native entry point. Run the [scripted example](https://github.com/oxdeai/oxdeai/blob/main/packages/openai-agents/examples/native.mjs)
from the root of a clean checkout with the pinned pnpm version.

```sh
pnpm --filter @oxdeai/openai-agents... install --frozen-lockfile && pnpm --filter '@oxdeai/openai-agents^...' build && pnpm -C packages/openai-agents example:native
```

A real SDK Runner uses a scripted model and an in-memory ledger. One credit
allows the first label. The second call returns a denial without writing a
label. No API key or model service is needed.

```ts
import { Agent } from "@openai/agents";
import { createGuardedTool } from "@oxdeai/openai-agents/native";
import { z } from "zod";

const label = createGuardedTool({
  agentId: "label-agent", engine, trustedKeySets, getState, setState, replayStore,
  authorizationTimeoutMs: 10_000,
}, {
  name: "provision_label",
  description: "Create a label",
  parameters: z.object({ label: z.string() }),
  estimatedCost: 1,
  execute: async ({ label }) => createLabel(label),
});
const agent = new Agent({ name: "Label agent", tools: [label] });
```

### What runs at each step

1. The SDK runs a [tool input guardrail](https://openai.github.io/openai-agents-js/guides/guardrails/).
   It binds the JavaScript `callId` as the intent ID and hashes the exact UTF-8
   `toolCall.arguments` string into `metadata_hash`. The application supplies the
   agent ID, fixed cost, schema and handler. Use a synchronous Zod object schema
   that preserves the input. Coercion, stripped keys and applied defaults that
   change the parsed JSON are rejected.
2. OxDeAI makes one decision. A policy DENY returns `rejectContent` with a
   fixed message. Authorization failures and timeouts trigger `throwException`.
   A replay refusal or a state version conflict is an authorization failure.
   The guard consumes the authorization ID and commits the budget before
   releasing the SDK input check.
3. The guard waits in `beforeExecute` for the SDK to invoke the same local
   call in the same run context. The adapter consumes that handoff once,
   checks name, ID, raw arguments, parsed values, cancellation and expiry,
   and passes only the verified frozen arguments to the handler. A mismatch
   at this stage fails the invocation. A handler exception propagates without
   an automatic retry. An ALLOW decision hook runs after successful execution.

### Limits

- A later guardrail, cancellation or interruption can stop dispatch after
  budget and replay state were committed. Those reservations remain consumed.
  The deadline (10 seconds by default) bounds admission through dispatch.
  It cannot undo an in-flight store write or stop a handler already running.
  A skipped invocation expires at the deadline while the process is alive.
- Use one shared, atomic replay store for the replay domain. The example's
  in-memory store lasts only for this process. Enforce business idempotency
  at the effect if two independently authorized requests must count as one.
- Only register local functions created by this factory. Handoffs, hosted
  tools including hosted MCP, local MCP, `computerTool`, `shellTool`,
  `applyPatchTool`, `agent.asTool()`, unwrapped handlers and other processes
  are outside its scope. The application, SDK and callbacks are trusted.
  Keep pre-approval input checks disabled. Approval/resume, streaming and
  SDK modes that clone or redact the call are outside the tested contract.

---

## Root adapter

The existing root import accepts `{ name, input, call_id }` and authorizes
only calls routed through the returned guard. The
[shape example](https://github.com/oxdeai/oxdeai/tree/main/examples/openai-agents-sdk) works without the Agents SDK.

## Installation

```sh
pnpm add @oxdeai/openai-agents @oxdeai/core
```

---

## Usage

```ts
import { createOpenAIAgentsGuard } from "@oxdeai/openai-agents";

const guard = createOpenAIAgentsGuard({
  engine,      // PolicyEngine from @oxdeai/core
  getState,    // () => { state, version } | Promise<{ state, version }>
  setState,    // (state, expectedVersion) => boolean | Promise<boolean>  (CAS)
  agentId: "gpu-agent-1",
  trustedKeySets: [myKeySet], // required, passed through to OxDeAIGuard
});

// In your tool execution handler:
const result = await guard(
  { name: "provision_gpu", input: { asset: "a100", region: "us-east-1" }, call_id: "call-xyz" },
  (verified) => provisionGpu(verified.args.asset as string, verified.args.region as string)
);
```

The `execute` callback is only invoked when the policy engine returns ALLOW
**and** the authorization artifact passes verification. On DENY, `OxDeAIDenyError`
is thrown and the callback is never called.

### Execution binding

The `execute` callback receives the **verified action**: the deep-frozen
`ProposedAction` snapshot that the guard evaluated and bound to the
authorization (`args` comes from `toolCall.input`). Read the tool name and arguments
from this argument, not from `toolCall`. The original input is caller-owned and
can change while authorization is awaited; the snapshot cannot.

- A zero-argument callback such as `() => executeTool(toolCall)` still compiles
  and runs, for backward compatibility, but it is **not** covered by this
  binding. Migrate it to `(verified) => ...`.
- The adapter reads each field of `toolCall` once, when the guard is called.
  Proxies, accessors and other non-plain values anywhere in the action it
  builds (including everything under `args`) are rejected with
  `OxDeAINormalizationError` before policy evaluation, replay consumption and
  state writes.
- The binding does not protect against malicious code running in the same
  process as the guard.

---

## With estimated cost

Attach `estimatedCost` and `resourceType` directly on the tool call to give
the default normalizer richer context:

```ts
await guard(
  {
    name: "provision_gpu",
    input: { asset: "a100", region: "us-east-1" },
    call_id: "call-xyz",
    estimatedCost: 500,
    resourceType: "gpu",
  },
  (verified) => provisionGpu(verified.args.asset as string, verified.args.region as string)
);
```

---

## With a custom intent mapper

Use `mapActionToIntent` when you need full control over how a tool call maps
to an OxDeAI `Intent`:

```ts
const guard = createOpenAIAgentsGuard({
  engine,
  getState,
  setState,
  agentId: "gpu-agent-1",
  trustedKeySets: [myKeySet],
  mapActionToIntent(action) {
    // action.name, action.args (from toolCall.input), action.context.agent_id available
    return buildProvisionIntent(action.args.asset as string, action.args.region as string);
  },
});
```

---

## Error handling

```ts
import {
  OxDeAIDenyError,
  OxDeAIAuthorizationError,
  OxDeAINormalizationError,
} from "@oxdeai/openai-agents";

try {
  await guard(toolCall, execute);
} catch (err) {
  if (err instanceof OxDeAIDenyError) {
    // Policy denied - err.reasons contains the violation codes
    console.error("denied:", err.reasons);
  } else if (err instanceof OxDeAIAuthorizationError) {
    // Authorization artifact missing or invalid - hard security failure
    throw err;
  }
}
```

---

## Deterministic boundary semantics

This adapter preserves the same deterministic, offline-verifiable boundary
semantics as every other OxDeAI protocol demo:

- **No Authorization = no execution**, even on ALLOW
- **DENY** blocks the execute callback before it is called
- **State (CAS) commit happens before `execute()` runs**, not after; a failure
  inside `execute()` does not roll the state commit back
- **Envelope verification** remains offline and deterministic

All of this is guaranteed by `@oxdeai/guard`, this package adds nothing on top.
See [`@oxdeai/guard` Known limits](../guard/README.md#known-limits) for what
this boundary does not cover (evaluator/state authority, external-resource
TOCTOU, post-execution-start audit semantics).

---

## Trust profile

**Declared.**

This adapter integrates the lower-level `OxDeAIGuard` boundary. `agent_id` is
fixed by deployment configuration (`config.agentId`) and is not proposer-controlled;
the same value is bound as `expectedAudience`, so an authorization issued for a
different audience fails closed.

Tool identity and recursion depth are **not** established from a
`TrustedExecutionContext` on this path. The default adapter normalization does not
populate `intent.tool` or `intent.depth`, so `ToolAmplificationModule` and
`RecursionDepthModule` do not constrain execution here. The adapter deliberately
does not derive `intent.tool` from the proposer-supplied tool-call name: doing so
would activate the module against a value the caller controls, which is weaker than
leaving it unset.

Deployments that require authenticated Tier 1 evaluator-input provenance should
establish trusted execution context at an authenticating PEP (where a principal is
actually authenticated and the route is resolved) and integrate `createSecureGuard`
from `@oxdeai/guard` there. A framework adapter has no authenticated principal of its
own, so it cannot construct that context honestly.

Replay protection defaults to a per-guard in-memory store. Multi-process or
restart-durable deployments must pass an explicit `replayStore`; see
`createRedisReplayStore` in `@oxdeai/guard`.

Wire `onBoundaryEvent` alongside `onDecision` to observe guard-boundary rejections
(replay, CAS conflict, hash-binding failure). The two streams are disjoint: a
boundary rejection produces no decision record.

---

## Architecture boundary

This package is a **thin binding only**. Do not add:

- Authorization logic
- Policy evaluation logic
- `verifyAuthorization` calls
- Runtime security semantics beyond the ToolCall → ProposedAction mapping

All of that lives in `@oxdeai/guard`.

---

## Cross-adapter validation

This adapter is cross-validated by `@oxdeai/compat` against the LangGraph
and CrewAI adapters. Equivalent intents produce identical decisions,
authorization artifacts, and denial reasons across all three runtimes.

| Test | What it proves |
|------|----------------|
| CA-1 | Same intent + isolated state → same ALLOW/DENY decision across all adapters |
| CA-6 | Per-action cap boundary: `amount == cap` → ALLOW (inclusive) |
| CA-7 | Per-action cap exceeded: `amount > cap` → DENY + `PER_ACTION_CAP_EXCEEDED` |
| CA-8 | PBT sweep: seeded variation, same decision + evidence across all adapters |
| CA-9 | Nonce replay → DENY + `REPLAY_NONCE` across all adapters |
| CA-10 | Concurrent isolation: 30 parallel calls, all ALLOW with isolated state |

See [`packages/compat/src/test/cross-adapter.test.ts`](../compat/src/test/cross-adapter.test.ts)
and [`docs/testing/delegation-pbt.md`](../../docs/testing/delegation-pbt.md).

---

## See also

- [OpenAI Agents SDK integration guide](https://github.com/oxdeai/oxdeai/blob/main/docs/integrations/openai-agents-sdk.md)
- [Adapter stack architecture](https://github.com/oxdeai/oxdeai/blob/main/docs/integrations/adapter-stack.md)
- [Adapter reference architecture](https://github.com/oxdeai/oxdeai/blob/main/docs/adapters/adapter-reference-architecture.md)
- [Root README](https://github.com/oxdeai/oxdeai/blob/main/README.md)

The execution-binding contract requires `@oxdeai/guard ^2.0.5`. Framework identifiers are captured once during translation. Top-level framework getters and Proxies may run during translation; only the constructed action is subject to Guard plain-data validation.
