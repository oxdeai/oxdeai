# Changelog

All notable changes to `@oxdeai/langgraph` will be documented in this file.

The format is based on Keep a Changelog.
This project follows Semantic Versioning.

> This file starts at 2.0.0. Versions 1.0.0 and 1.0.1 were published without a
> changelog; the 2.0.0 entry below reconstructs the delta from the published
> `@oxdeai/langgraph@1.0.1` npm artifact.

---

## [Unreleased]

### Added

- Optional `@oxdeai/langgraph/native` LangChain v1 `wrapToolCall` middleware,
  pinned real-`createAgent` integration tests and an offline runnable example.
- Verified-argument dispatch and a pre-dispatch authorization deadline, including
  late-completion blocking. Existing shape adapter and protocol are unchanged.
- Explicit native limits and an application-operation idempotency matrix;
  independent authorizations do not imply business exactly-once execution.

## [2.0.1] - 2026-11-18

Requires `@oxdeai/guard ^2.0.5`, the Guard release that carries the ACT-1
action snapshot and the OBS-E delegation-input snapshot. Guard 2.0.4 was an
unpublished candidate and is excluded by this range.

### Security

- Require ACT-1-corrected `@oxdeai/guard ^2.0.5`; Guard 2.0.4 is excluded.
- Capture the optional framework identifier once, including accessor/Proxy inputs.
  Top-level getter/Proxy code still runs during translation; it is not sandboxed.
- **ACT-1 (adapter execution binding): the documented executor read the
  caller-owned input, not the action that was authorized.** `createLangGraphGuard`
  typed `execute` as `() => Promise<T>` and documented
  `() => executeTool(toolCall)`. A closure like that reads `toolCall` after
  the guard has verified the action and awaited the replay consume and the CAS
  state write. A mutation during those awaits (tool name, amount, nested
  arguments, or a swapped `args` object) executed a value that was never
  authorized. `execute` is now typed `(verified: ProposedAction) => Promise<T>`:
  it receives the deep-frozen action snapshot that the guard verified, with
  `args` taken from `toolCall.args`, the same object passed to `beforeExecute` and
  `onDecision`. The README, the JSDoc example and the repository example now read
  the tool name and arguments from that argument. Affected: `>=2.0.0` when used
  with the documented closure pattern.

### Compatibility

- Source compatible. A zero-argument executor still type-checks and runs, but it
  is **not** covered by the binding: migrate `() => tool(toolCall)` to
  `(verified) => tool(verified.name, verified.args)`.
- `LangGraphGuardFn` changes its `execute` parameter type. Code that names
  that type, or wraps the guard function with a stricter `execute` type,
  may need its annotation updated.
- With guard ^2.0.5, actions must be plain data: Proxies, accessors, class
  instances, `Date`, `Map`, `Buffer`, typed arrays, functions and objects from
  another realm anywhere under `args` are rejected with
  `OxDeAINormalizationError` before evaluation, replay consumption and state
  writes. Hooks and executors receive a frozen object.

### Limits

- The binding covers executors that read their argument. The adapter cannot
  make the framework input immutable, and it does not try to.
- It does not protect against malicious code running in the same process as
  the guard.

---

## [2.0.0] - 2026-09-25

**Baseline for this entry:** the published `@oxdeai/langgraph@1.0.1` npm artifact
(2026-03-19). The version was set to `1.0.1` at `8797931`; the packed
`dist/types.d.ts` of that artifact is used as the authoritative comparison surface.

> ⚠️ The published `1.0.1` artifact declares `"@oxdeai/core": "workspace:*"` and
> `"@oxdeai/guard": "workspace:*"`, so **it cannot be installed standalone from the
> public registry**. That is a defect of the historical release process, not of the
> source. See **Packaging** below.

### Breaking

- **Requires `@oxdeai/core` 2.0 and `@oxdeai/guard` 2.0.** Both dependencies move
  to a major line with breaking API and runtime-semantic changes; see those packages'
  changelogs.
- **`getState` now returns versioned state** — `{ state, version }` rather than
  `State`. A store returning no version fails closed.
- **`setState` is now compare-and-set** — `(state, expectedVersion) => boolean`
  rather than `(state) => void`. Returning `false` blocks execution.
- **`strict?: boolean` removed from `LangGraphGuardConfig`.** The field was declared but never
  read, and never reached the guard. It was inherited from the `@oxdeai/guard@1.0.1`
  config shape, where it was also inert. Nothing replaces it — it was not a security
  control, and presenting it as one was the problem.
- **`expectedAudience` is enforced by the guard.** The adapter derives it from
  `config.agentId`, so no caller change is required, but an authorization whose
  audience does not match that agent identity now fails closed.

### Added

Configuration forwarded through to `OxDeAIGuard`. These were supported by the guard
but unreachable through this adapter:

- **`replayStore`** — durable `auth_id` / `delegation_id` tracking. Without it the
  guard creates a per-instance in-memory store, so in a horizontally scaled or
  restart-prone deployment replay protection did not hold across processes and the
  adapter offered no way to fix that.
- **`onBoundaryEvent`** — the guard-boundary audit stream. It is disjoint from
  `onDecision`, so replay rejections, CAS conflicts and hash-binding failures
  previously produced **no audit record at all** for adapter consumers.
- **`computeStateHash`** — custom live-state hash strategy, required when
  authorizations are issued by an external provider whose state canonicalization
  differs from the core engine's.
- `trustedKeySets` is exposed on the adapter config for strict authorization
  verification.

### Trust profile

Unchanged and now documented explicitly in the README: **declared**.

This adapter integrates the lower-level `OxDeAIGuard` boundary. `agent_id` is fixed
by deployment configuration and is not proposer-controlled. Tool identity and
recursion depth are **not** established from a `TrustedExecutionContext`:
`intent.tool` and `intent.depth` are not populated by the default normalization, so
`ToolAmplificationModule` and `RecursionDepthModule` do not constrain this path.

This release makes **no Tier 1 evaluator-input provenance claim**. Deployments
requiring it should establish trusted execution context at an authenticating PEP and
integrate `createSecureGuard` from `@oxdeai/guard` there. A `createSecureGuard`
adapter entry point is tracked as future work; a framework adapter has no
authenticated principal of its own and cannot construct that context honestly.

### Packaging

- **Workspace dependencies now use `workspace:^`**, so the packed artifact declares
  `^2.0.0` ranges instead of the exact pin `workspace:*` resolves to. This fixes
  standalone installation and lets the adapter tolerate a compatible guard or core
  patch without a republish.
- An explicit `files` field is declared. The artifact no longer ships `src/`,
  `tsconfig.json` or compiled test files.
- `prepack` now rebuilds before packing, so a stale `dist/` cannot be published.
- `repository` (with `directory`), `homepage` and `bugs` are declared for npm
  provenance.
- This changelog file was added; the package previously shipped none.
