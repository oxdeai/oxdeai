# Locked conformance corpora: change history

This file records changes to the locked conformance corpora in `docs/spec/test-vectors/`.

## Locked corpora

A locked corpus is a stable, versioned conformance reference. Implementations are assessed against it, so its expected results must not change silently.

- **Correcting an expected result** requires all three of:
  - an explicit normative justification, citing the governing specification text;
  - maintainer approval;
  - an entry in this file.
- **Normative evolution** means changing what a conforming implementation must do, as opposed to correcting a corpus that contradicts the specification. It requires a separate, explicitly approved versioning decision. It is not made through a correction entry.

## Applicability

- **The policy applies from the date of this register (2026-12-05) onward.** The first entry, dated 2026-12-04, is recorded here retrospectively as the correction that prompted the register.
- **Earlier changes are not judged against it.** Changes made before the register are not violations of requirements this register introduced.
- **The register is not a complete history.** It starts with its first entry. The Git history of each corpus file is the record of earlier changes.

## Terms

These properties are independent. Establishing one does not establish the others.

| Property | Meaning | Where it is defined |
|---|---|---|
| Corpus authority | Which file is the single editable source for a logical corpus | [corpus-authority.md](../../conformance/corpus-authority.md) |
| Lock status | Whether the conformance specifications designate the corpus as locked, and since when | [test-vectors-v1.md](../conformance/test-vectors-v1.md) §3.1, [verification-v1.md](../verification/verification-v1.md) §10 |
| Corpus version | The version a corpus declares for itself, if any | The corpus file |
| Content integrity | Whether the file's bytes match a recorded SHA-256 | The entries below |
| Normative justification | The specification text and decision that authorize a change | The entries below |

Hashes in this file are SHA-256 over the committed file bytes. They record history and are not enforced automatically.

---

## 2026-12-04: `authorization-v1.json`, `auth-expiry-wins-over-expires-at`

**Type:** expected-result correction.

### Change

| Field | Before | After |
|---|---|---|
| `expected.decision` | `DENY` | `DENY` (unchanged) |
| `expected.error` | `EXPIRED` | `INVALID_SIGNATURE` |
| `description` | "expiry precedence: … verifier MUST use expiry, not expires_at" | Rewritten to describe the `expiry` / `expires_at` conflict and both violations |

No other vector, artifact, key, signature or input in the corpus changed.

| Violation | Code |
|---|---|
| Determining (at verification step 5) | `AUTH_SIGNATURE_INVALID` |
| Additional | `AUTH_EXPIRED` |

### Normative justification

- **SG-013**, decided in **issue #430**, is the authorized normative justification for PR #447. This was confirmed by the maintainer on 2026-12-05. The record is maintainer-supplied evidence; the issue itself was not retrieved when this entry was written.
- [authorization-v1.md](../artifacts/authorization-v1.md) §5, *Expiry field resolution*, rule 5: if `expiry` and `expires_at` are both present and differ, the artifact is rejected with `AUTH_SIGNATURE_INVALID`. `expiry` still governs the expiry check, so an expired `expiry` also yields `AUTH_EXPIRED`.
- [verification-v1.md](../verification/verification-v1.md) §9.1: conformance compares the verdict and the determining code. The determining code is the first failing step in the §5 reference sequence. Rule 5 fails at step 5, before the expiry check.

The previous expected result contradicted these rules: `EXPIRED` named the additional violation rather than the determining one.

### Provenance

| Item | Value |
|---|---|
| Implementation commit | `88e117b` |
| Merge commit | `65719d4` (PR #447) |
| Corpus SHA-256 before (`b28feb7`) | `0ba9761e1c31badffb21de7f5746a0b4f588c6ebc2d7113c024738448538961d` |
| Corpus SHA-256 after (`65719d4`) | `b0209a08f7d2c24779b1684a9d94527ea7f7dc906134abe917b0ae616749403b` |

Historical commit `71043db` has the same corpus hash as `b28feb7`.

### Impact

| Aspect | Effect |
|---|---|
| Authorization verdict | None. The authorization was denied before the correction and is denied after it. |
| Determining error code | Changed. It is now `AUTH_SIGNATURE_INVALID` (`expected.error: INVALID_SIGNATURE`), no longer `AUTH_EXPIRED` (`EXPIRED`). |
| Conformance expectations | Changed for this vector only. Under verification-v1.md §9.1 a conforming result must deny **and** report the determining code. |
| Independent verifier compatibility | A verifier that returns `EXPIRED` for this vector still denies the authorization correctly. It fails the corrected detailed conformance expectation, because it reports the additional violation as the determining one. A consumer that compares only the verdict is unaffected. |

A verifier that resolves `expires_at` in place of `expiry` and therefore allows this authorization was non-conforming before the correction and remains non-conforming after it.
