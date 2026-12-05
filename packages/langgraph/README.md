# @oxdeai/langgraph
The root entry point maps LangGraph-style tool calls to @oxdeai/guard without
registering a hook. The additive `@oxdeai/langgraph/native` entry point registers
LangChain v1 `wrapToolCall` middleware. Verification stays local and fail-closed.

---

## What this package does

LangGraph tool calls (`{ name, args, id }`) carry no agent identity and use
a different shape from OxDeAI's `ProposedAction`. This adapter:

1. Injects `agentId` from config into every call (tool calls carry no agent identity)
2. Maps `toolCall.id` → `context.intent_id`
3. Passes the resulting `ProposedAction` to `OxDeAIGuard`

Everything else - policy evaluation, authorization verification, state
persistence, fail-closed behavior - happens inside `@oxdeai/guard`.

---

## Integration level

The root entry point remains a **shape adapter**:

- It does not depend on or import LangGraph. Its input is a plain object with the LangGraph tool-call fields
  (`{ name, args, id }`).
- It registers no LangGraph hook, callback or middleware. Nothing is intercepted automatically.
- Enforcement covers only the calls your code passes to the returned guard function, with the tool run
  inside `execute`. Any other path that runs the tool is not authorized by OxDeAI.
- Compatibility with a specific LangGraph release's objects is not tested in this repository.
- [`examples/langgraph`](https://github.com/oxdeai/oxdeai/tree/main/examples/langgraph) runs a real
  `@langchain/langgraph` `StateGraph` to propose tool calls, then enforces them with this adapter in
  application code after the graph returns. It does not use a LangGraph `ToolNode` or any LangGraph hook.
- The new native path is described below; this does not change the root API.

---

## Installation

```sh
pnpm add @oxdeai/langgraph @oxdeai/core
```

---

## Usage

```ts
import { createLangGraphGuard } from "@oxdeai/langgraph";

const guard = createLangGraphGuard({
  engine,      // PolicyEngine from @oxdeai/core
  getState,    // () => { state, version } | Promise<{ state, version }>
  setState,    // (state, expectedVersion) => boolean | Promise<boolean>  (CAS)
  agentId: "gpu-agent-1",
  trustedKeySets: [myKeySet], // required, passed through to OxDeAIGuard
});

// In your LangGraph tool node:
const result = await guard(
  { name: "provision_gpu", args: { asset: "a100", region: "us-east-1" }, id: "call-xyz" },
  (verified) => provisionGpu(verified.args.asset as string, verified.args.region as string)
);
```

The `execute` callback is only invoked when the policy engine returns ALLOW
**and** the authorization artifact passes verification. On DENY, `OxDeAIDenyError`
is thrown and the callback is never called.

### Execution binding

The `execute` callback receives the **verified action**: the deep-frozen
`ProposedAction` snapshot that the guard evaluated and bound to the
authorization (`args` comes from `toolCall.args`). Read the tool name and arguments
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
    args: { asset: "a100", region: "us-east-1" },
    id: "call-xyz",
    estimatedCost: 500,
    resourceType: "gpu",
  },
  (verified) => provisionGpu(verified.args.asset as string, verified.args.region as string)
);
```

---

## With a custom intent mapper

Use `mapActionToIntent` when you need full control over how a tool call maps
to an OxDeAI `Intent` (e.g. to set a precise `amount`, `asset`, or `target`):

```ts
import { createLangGraphGuard } from "@oxdeai/langgraph";

const guard = createLangGraphGuard({
  engine,
  getState,
  setState,
  agentId: "gpu-agent-1",
  trustedKeySets: [myKeySet],
  mapActionToIntent(action) {
    // action.name, action.args, action.context.agent_id and intent_id are available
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
} from "@oxdeai/langgraph";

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

The root shape adapter is a **thin binding only**. Do not add:

- Authorization logic
- Policy evaluation logic
- `verifyAuthorization` calls
- Runtime security semantics beyond the ToolCall → ProposedAction mapping

All of that lives in `@oxdeai/guard`. The additive native entry point only
registers the framework hook, binds verified dispatch and bounds its wait; it
does not implement policy, signatures, state verification or replay logic.

---

## Cross-adapter validation

This adapter is cross-validated by `@oxdeai/compat` against the OpenAI Agents
SDK and CrewAI adapters. Equivalent intents produce identical decisions,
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

- [LangGraph integration guide](https://github.com/oxdeai/oxdeai/blob/main/docs/integrations/langgraph.md)
- [Adapter stack architecture](https://github.com/oxdeai/oxdeai/blob/main/docs/integrations/adapter-stack.md)
- [Adapter reference architecture](https://github.com/oxdeai/oxdeai/blob/main/docs/adapters/adapter-reference-architecture.md)
- [Root README](https://github.com/oxdeai/oxdeai/blob/main/README.md)

The execution-binding contract requires `@oxdeai/guard ^2.0.5`. Framework identifiers are captured once during translation. Top-level framework getters and Proxies may run during translation; only the constructed action is subject to Guard plain-data validation.


## Native LangChain v1 middleware

```ts
import { createAgent } from "langchain";
import { createLangChainMiddleware } from "@oxdeai/langgraph/native";

const oxdeai = createLangChainMiddleware({
  engine, agentId: "gpu-agent-1", trustedKeySets: [myKeySet],
  getState, setState, replayStore,
  authorizationTimeoutMs: 10_000,
});
const agent = createAgent({ model, tools, middleware: [otherMiddleware, oxdeai] });
```

Install `langchain` to use this optional subpath. Tested with exact
`langchain@1.6.10`, `@langchain/core@1.5.2` and transitive LangGraph `1.7.7`;
peer range `~1.6.10`. A range is not evidence for every version in that range.
The root shape adapter still does not import LangChain. Its existing example
and API are unchanged. A clean-clone, no-key command is in
[`examples/langchain-native`](../../examples/langchain-native/README.md).

Register OxDeAI **last / innermost** among wrap middleware. LangChain's first
wrapper wraps the rest. The native hook captures tool identity, delegates policy
and binding to the existing guard, then hands the framework a new tool call
whose name and deeply frozen args come from the guard's verified snapshot.
An outer middleware changing the original object while authorization waits
cannot change those values. Changes *before* authorization are evaluated as the
new proposal, not ignored. No core or wire-format changes are made.

### Native boundary and limits

- Real `createAgent` integration tests observe protected tool effects on ALLOW,
  DENY, errors, timeout, mutation, replay and state mismatch. On the pinned
  framework, middleware errors escape agent invocation by default, rather than
  becoming ordinary tool-error messages. An outer error handler can choose to
  continue, but cannot cause this hook to call the protected handler on denial.
- A positive authorization deadline defaults to 10 seconds (maximum
  2147483647 ms). Expiry blocks dispatch even if pending guard work later
  completes. This is **not cancellation of the underlying guard I/O**: a late
  completion may consume an authorization or commit policy state. It never
  undoes those records. The timer stops at dispatch; a slow or failed effect is
  not misreported as a pre-execution timeout. Reconcile uncertain effects.
- Requires a matching, local invokable tool. Hosted/provider-side tools do not
  pass through this local boundary. Unknown/non-invokable tools fail closed.
  Tool implementations, schemas (including transforms/defaults), model and
  middleware configuration are trusted deployment code. The verified args still
  pass through the tool schema inside the LangChain handler. Transforms, defaults
  and coercion can therefore make the tool receive values other than those
  authorized. Use **non-transforming schemas for protected tools**. Behavior
  reading ambient state can also change business meaning; validate that executed
  effects match the authorized args.
- Nothing enforces middleware placement automatically. A later/inner mutator,
  direct tool invocation, another graph, subprocess, hosted tool or malicious
  same-process code bypasses this boundary. Protect effect credentials/endpoints
  separately where non-bypassability is required. This is not a sandbox.
- Normalization defaults cost to zero and infers action type from the name.
  Deploy a custom `mapActionToIntent` for economic amounts; preserve all binding
  fields, including an args digest covering `operation_id`. A mapper that drops
  args defeats that binding. No authenticated principal, `intent.tool` or depth
  is invented; the existing declared trust profile still applies.
- Each `auth_id` is single-use, not a business idempotency key. Two independently
  valid authorizations can produce two effects for the same business operation.
  Put `operation_id` **inside tool args** and check it atomically with the effect
  inside the tool, after authorization. Identical business args with different
  bound operation IDs represent distinct operations. Never mark an operation
  completed in outer middleware before authorization succeeds.
- Native middleware does not retry effects. Outer retry middleware or a model's
  next proposal may reauthorize; use durable replay storage plus application
  idempotency and reconciliation as appropriate. In-memory examples do not
  establish production durability, cross-process atomicity or exactly-once work.

The operation matrix proves both the unguarded two-effect case (two distinct
`auth_id`s each consumed once) and guarded one-effect case; it does not claim
cross-authorization duplicate prevention as a protocol guarantee.
