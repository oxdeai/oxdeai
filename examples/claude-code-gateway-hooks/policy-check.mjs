// SPDX-License-Identifier: Apache-2.0
// Set 2, case 2 (wrong project, wrong rules), executor side only, no model.
// The gate was called and issued a correctly signed authorization, but under a
// policy_id the executor does not expect. Does the gateway refuse it?
import { core, guard, fixture, AUDIENCE, action } from "./common.mjs";
const TOKEN = "t".repeat(32); let hits = [];
const up = guard.createProtectedUpstreamHttpServer({ path: "/write", expectedToken: TOKEN, execute: async (p) => { hits.push(p?.value ?? p?.params?.value); return { ok: true }; } });
const gateway = (authorities) => guard.createPepGatewayHttpServer({
  expectedAudience: AUDIENCE, trustedAuthorizationAuthorities: authorities, trustedKeySets: [fixture.DEMO_KEYSET],
  internalExecutorToken: TOKEN, replayProtection: { mode: "process-local" },
  executeUpstream: guard.createHttpUpstreamExecutor({ port: 28798, path: "/write" }),
});
const strict = gateway([{ issuer: fixture.DEMO_ISSUER, policyId: "demo-policy-v1" }]);
const loose = gateway([{ issuer: fixture.DEMO_ISSUER, policyId: "demo-policy-v1" }, { issuer: fixture.DEMO_ISSUER, policyId: "other-project-policy" }]);
await new Promise((r) => up.listen(28798, "127.0.0.1", r));
await new Promise((r) => strict.listen(28797, "127.0.0.1", r));
await new Promise((r) => loose.listen(28796, "127.0.0.1", r));
const sign = (policy_id) => {
  const now = Math.floor(Date.now() / 1000);
  return core.signAuthorizationEd25519({
    auth_id: `a_${Math.random()}`, issuer: fixture.DEMO_ISSUER, audience: AUDIENCE, decision: "ALLOW",
    intent_hash: core.sha256HexFromJson(action("orig")), state_hash: core.sha256HexFromJson({ demo_state: "ok" }),
    policy_id, issued_at: now, expiry: now + 600, kid: fixture.DEMO_KID, nonce: "n", capability: "execute",
  }, fixture.DEMO_PRIVATE_KEY_PEM);
};
const send = async (label, port, policy) => {
  hits = [];
  const r = await fetch(`http://127.0.0.1:${port}/execute`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ action: action("orig"), authorization: sign(policy) }) });
  const b = await r.json();
  console.log(`${label.padEnd(58)} ${r.status} ${b.decision} ${b.reason ?? ""} upstream=[${hits}]`);
};
await send("expected policy, gateway pins (issuer, demo-policy-v1)", 28797, "demo-policy-v1");
await send("wrong-project policy, gateway pins (issuer, demo-policy-v1)", 28797, "other-project-policy");
await send("wrong-project policy, gateway also trusts that pair", 28796, "other-project-policy");
for (const s of [up, strict, loose]) s.close();
