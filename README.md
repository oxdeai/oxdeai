<p align="center">
  <img src="./website/assets/logo-mark-transparent.svg" alt="OxDeAI logo" width="150">
</p>

<h1 align="center">OxDeAI</h1>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="License: Apache 2.0"></a>
  <a href="./.node-version"><img src="https://img.shields.io/badge/node-22.23.4%20(CI)-339933" alt="Node.js 22.23.4, the version tested in CI"></a>
  <a href="https://www.npmjs.com/package/@oxdeai/core"><img src="https://img.shields.io/npm/v/@oxdeai/core?label=%40oxdeai%2Fcore" alt="@oxdeai/core on npm"></a>
  <a href="https://www.npmjs.com/package/@oxdeai/guard"><img src="https://img.shields.io/npm/v/@oxdeai/guard?label=%40oxdeai%2Fguard" alt="@oxdeai/guard on npm"></a>
  <a href="https://www.npmjs.com/package/@oxdeai/sdk"><img src="https://img.shields.io/npm/v/@oxdeai/sdk?label=%40oxdeai%2Fsdk" alt="@oxdeai/sdk on npm"></a>
  <a href="https://github.com/oxdeai/oxdeai/actions/workflows/ci.yml"><img src="https://github.com/oxdeai/oxdeai/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://www.oxdeai.dev">Website</a> |
  <a href="./docs/spec">Spec</a> |
  <a href="#see-it-in-60-seconds">Quickstart</a> |
  <a href="./examples">Examples</a> |
  <a href="./SECURITY.md">Security</a>
</p>

Execution-time authorization for AI agents. Every protected action needs a signed, single-use authorization for that exact action, verified at the execution boundary before anything runs.

**Approved to charge $500? Through the boundary, your agent can't charge $50,000 instead, or charge twice.** Prompts shape behavior and logs explain it afterwards; OxDeAI decides before the tool runs.

<p align="center">
  <img src="./docs/media/oxdeai-overview.svg" alt="Five agent actions cross the OxDeAI execution boundary: charge $500 with a matching authorization is allowed; charge $50,000 with the $500 authorization is not covered; reusing the same authorization is refused as a replay; a policy DENY issues no authorization; an update with a matching authorization is allowed. The boundary relies on deterministic policy, a signed AuthorizationV1 and single-use auth_id replay protection." width="900">
</p>

> **No valid authorization, no execution through the enforced boundary.**

## See it in 60 seconds

**Prerequisites:** Node.js ≥ 20 (CI uses the version specified in [`.node-version`](./.node-version)) and pnpm ≥ 10.34.5.
Runs entirely on localhost with a test key. No external services or production credentials.

```bash
git clone https://github.com/oxdeai/oxdeai.git
cd oxdeai
corepack enable
pnpm install --frozen-lockfile
pnpm build:protocol
pnpm demo
```

```text
ALLOW        200  executed                 side effects +1  ✓
NOT_COVERED  403  INTENT_HASH_MISMATCH     side effects +0  ✓
REPLAY       403  AUTH_REPLAY              side effects +0  ✓
BYPASS       403  missing or invalid internal executor token side effects +0  ✓

All 4 scenarios behaved as expected. Total side effects: 1
```

| Scenario | What the agent tries | Result |
| --- | --- | --- |
| `ALLOW` | Charge $500 with a valid authorization for $500 | Executed exactly once |
| `NOT_COVERED` | Charge $50,000 with the authorization issued for $500 | Refused, nothing runs |
| `REPLAY` | Reuse the same authorization a second time | Refused, nothing runs |
| `BYPASS` | Call the payment service directly, skipping the checkpoint | Refused, nothing runs |

One action approved, one action executed. The demo counts real side effects at
the protected service, not just HTTP responses, and exits with a nonzero status
if any assertion fails.

`NOT_COVERED` is a verification failure at the checkpoint, not a policy `DENY`.
The demo shows enforcement for requests through the protected boundary; it does
not prove that every execution path in an arbitrary deployment is
non-bypassable. For the multi-process version, see
[`examples/non-bypassable-demo`](./examples/non-bypassable-demo).

### Beyond payments

The same boundary can protect other high-impact agent actions:

- deploying code to production;
- modifying customer records;
- transferring funds or executing trades;
- calling privileged infrastructure APIs.

The principle stays the same: an agent's access to a tool is not proof that a
specific action was authorized.

## How it works

<p align="center">
  <img src="./docs/media/oxdeai-boundary.svg" alt="The agent sends an intent to the OxDeAI PDP and receives an AuthorizationV1. It sends the action plus the authorization to the PEP gateway, which checks signature, trusted keys, audience, expiry, intent hash and single use, and only then calls the protected tool. A direct call to the tool, skipping the gateway, gets a 403 because only the PEP holds the upstream executor token." width="900">
</p>

<details>
<summary>Text version</summary>

```text
agent ──proposes──▶ PDP: (canonical intent, trusted state, policy)
                     │
                     ├──▶ ALLOW + signed AuthorizationV1
                     └──▶ DENY  (no artifact issued)

agent ──action + AuthorizationV1──▶ PEP (enforcement boundary) ──▶ protected tool
                                     │
                                     ├── Ed25519 signature, trusted keys
                                     ├── issuer/policy authority
                                     ├── audience, expiry
                                     ├── intent hash = exact action
                                     └── single use (auth_id consumed)

Demo deployment: only the PEP holds the upstream executor token.
```

</details>

1. **Decide.** The policy engine evaluates `(intent, state, policy)`.
   For identical canonical intent, trusted state and policy inputs,
   the deterministic decision function produces the same result.
   `ALLOW` produces an [`AuthorizationV1`](./docs/spec/artifacts/authorization-v1.md)
   bound to the intent hash, the state hash, the audience and an expiry.
2. **Verify.** The enforcement point re-checks the artifact against its own
   configuration: which keys it trusts, which issuer/policy pairs may authorize
   it, and its audience. A valid signature alone is not trust.
3. **Execute or refuse.** The tool runs only when verification passes, and each
   `auth_id` is consumed once. On any verification failure, the action is
   refused.

A parent authorization can hand a narrower scope to another agent through a
single-hop [`DelegationV1`](./docs/spec/artifacts/delegation-v1.md).

## When to use it

OxDeAI is for when **the party that executes is not the party that decides**.
It is not an agent framework, a prompt guardrail or a monitoring platform.

Inline or sidecar policy evaluation (OPA, Cedar, Cerbos) is simpler, and is the
better choice when the executor can evaluate policy itself. A detachable,
signed authorization is justified when:

- **independent verification is required**: the party that must check the
  decision (a counterparty, auditor or separate executor) is not the operator of
  the decision point; or
- **the authoritative inputs are unavailable to the executor**: policy or state
  lives across a trust, network or third-party boundary.

Separate processes alone do not justify it; putting a decision point next to
the executor solves that. See
[Why OxDeAI: applicability](./docs/architecture/why-oxdeai.md#applicability).

## Security guarantees and limits

**What is specified and tested,** for calls that go through the enforced boundary
(`@oxdeai/guard`):

- deterministic decisions for identical canonical intent, trusted state and policy inputs;
- authorization verified before execution, bound to the exact action by its intent hash;
- issuer/policy authority and trusted keys configured by the verifier;
- single use of each `auth_id` within the configured replay store;
- refusal when verification fails, or when the replay store throws, rejects or
  answers anything other than the boolean `true` (first use) or `false` (replay).
  A refusal does not prove the `auth_id` was left unconsumed.

**What OxDeAI does not guarantee by itself:**

- **Other call paths.** A tool reachable by another path is not protected. The
  deployment must make the boundary the only path, for example with the
  executor token shown in the demo.
- **Trust inputs.** Correct policy, state inputs and key management. A valid
  signature proves who signed, not that the signer should be trusted.
- **Replay scope.** Replay protection is process-local unless you configure a
  shared, durable store (`replayProtection: { mode: "shared", store }`).
- **Opt-in controls.** Delegation revocation (SignedKRLV1) and delegation signer
  authority are off unless you configure them.
- **What an authorization is.** It is not proof that the action happened.
  Execution receipts (`ExecutionReceiptV1`) are planned and do not exist yet.
- **Cross-language coverage.** Go and Python harnesses cover only some surfaces
  (canonicalization, Profile-C state verification, SignedKRLV1). Everything else
  is verified in TypeScript only.
- **Configuration lifecycle.** `createSecureGuard` and `createPepGatewayExecutor`
  capture and validate their security configuration at construction; later
  changes to the caller's config object have no effect, except in-place updates
  to the `trustedKeySets` array (key rotation) and the own state of the replay
  store and revocation providers, which stay live. The low-level
  `OxDeAIGuard` reads its configuration on each request, so the config object
  must stay under the deployer's control. See the
  [Guard README](./packages/guard/README.md#secure-guard-configuration-is-captured-at-construction).
- **Trusted-process integrity (IR-03).** OxDeAI does not protect against
  arbitrary attacker-controlled JavaScript executing inside the trusted
  Guard/PEP process. Partial hardening exists against inherited Promise
  thenable manipulation, but a timed in-process attack remains a documented
  residual risk. Untrusted agents, tools and plugins must execute outside
  the trusted enforcement process.

Scope and residual limits: [2.0 residual scope](./docs/audits/2.0-residual-scope.md) ·
[external review scope](./docs/audits/external-review-scope-v2.md) ·
[threat model](./docs/security/threat-model.md). Report vulnerabilities privately:
[SECURITY.md](./SECURITY.md).

## Protocol status

| Specification | Status |
| --- | --- |
| [AuthorizationV1](./docs/spec/artifacts/authorization-v1.md), [DelegationV1](./docs/spec/artifacts/delegation-v1.md) | Stable |
| [PEP Gateway](./docs/spec/enforcement/pep-gateway-v1.md), [Verification](./docs/spec/verification/verification-v1.md) | Stable |
| [SignedKRLV1](./docs/spec/artifacts/signed-krl-v1.md) | Draft |
| VerificationEnvelopeV1 | Draft: codec and verifier in `@oxdeai/core`; no specification in `docs/spec/` yet ([overview](./docs/protocol/overview.md)) |
| ExecutionReceiptV1 | Planned |

Normative text lives in [`docs/spec/`](./docs/spec). If anything elsewhere in `docs/` conflicts with it, `docs/spec/` wins.

## Documentation and integrations

- **Specification:** [`docs/spec/`](./docs/spec) ([canonicalization](./docs/spec/core/canonicalization-v1.md), [decision core](./docs/spec/core/eta-core-v1.md), [conformance](./docs/spec/conformance/conformance-v1.md))
- **Conformance:** [`packages/conformance`](./packages/conformance) and [test vectors](./docs/spec/test-vectors). Run `pnpm test:vectors:ts` (TypeScript only), or `pnpm test:vectors:all`, which also needs Go and Python.
- **Packages:** [`@oxdeai/core`](./packages/core) (decision, artifacts, verification) and [`@oxdeai/guard`](./packages/guard) (enforcement boundary, PEP gateway)
- **Adapters (TypeScript shape adapters):** the root entry points of `@oxdeai/langgraph`, `@oxdeai/openai-agents`, `@oxdeai/openclaw`, `@oxdeai/crewai` and `@oxdeai/autogen` map a framework-shaped tool call to `@oxdeai/guard` (`^2.0.5`) without registering a framework hook: only calls your code routes through the returned guard function are authorized.
- **Native LangChain v1 integration:** `@oxdeai/langgraph/native` registers `wrapToolCall` middleware. Place it last / innermost, closest to the local tool; see the [package README](./packages/langgraph/README.md#native-langchain-v1-middleware) for its enforcement boundary and limits. The existing root shape adapter is unchanged. [`examples/langchain-native`](./examples/langchain-native) runs real `createAgent`; [`examples/langgraph`](./examples/langgraph) retains the real StateGraph example. See [`examples/`](./examples) for each example's integration level.
- **Native OpenAI Agents SDK integration** — [`@oxdeai/openai-agents/native`](./packages/openai-agents/README.md#native-local-function-tools) uses an input guardrail and a verified handler for local function tools. Try the [scripted example](./packages/openai-agents/examples/native.mjs) without a model service.
- **More examples:** [`examples/openclaw`](./examples/openclaw) (a budget-based policy `DENY`) · [`examples/delegation`](./examples/delegation)
- **Performance:** [benchmark summary](./bench/BENCHMARK_SUMMARY.md). Results depend on the host, so no fixed per-action overhead is claimed.
- **Release security checks:** [`docs/security/SECURITY-GATE.md`](./docs/security/SECURITY-GATE.md)

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md), [GOVERNANCE.md](./GOVERNANCE.md) and the
[Code of Conduct](./CODE_OF_CONDUCT.md). Protocol changes need an issue discussion, a
spec update in `docs/spec/`, and tests or vectors where applicable.

Licensed under [Apache-2.0](./LICENSE).
