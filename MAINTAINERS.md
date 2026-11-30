# OxDeAI Maintainers

Roles, rights and the path to each role are defined in `GOVERNANCE.md` §5. Scopes map to paths in `.github/CODEOWNERS`.

Changes to this file are made by pull request, as `GOVERNANCE.md` §5.1 describes.

## Lead maintainer

| Name | GitHub | Scopes | Security advisories | Since |
|---|---|---|---|---|
| Ange Yobo | @AngeYobo | all | yes | project start |

## Maintainers

None yet.

## Reviewers

None yet.

## Emeritus

None yet.

## Scopes

| Scope | Paths |
|---|---|
| spec | `docs/spec/`, `SPEC.md` |
| conformance | `docs/spec/test-vectors/`, `packages/conformance/`, `go-harness/`, `python-harness/`, `scripts/conformance/`, `scripts/corpus/` |
| verification | `packages/core/src/verification/`, `packages/core/src/crypto/`, `packages/core/src/snapshot/`, `packages/core/src/replay/` |
| engine | `packages/core/src/policy/`, `packages/core/src/delegation/`, `packages/core/src/determinism/` |
| guard and gateway | `packages/guard/`, `packages/sdk/`, `scripts/pep-gateway.mjs` |
| adapters | `packages/langgraph/`, `packages/openai-agents/`, `packages/crewai/`, `packages/autogen/`, `packages/openclaw/`, `packages/sift/` |
| release and security | `.github/`, `scripts/release-2.0/`, `scripts/release-preflight.mjs`, `security/`, `SECURITY.md`, `GOVERNANCE.md`, `MAINTAINERS.md` |
| docs | `docs/` outside `docs/spec/`, `examples/`, `website/` |
