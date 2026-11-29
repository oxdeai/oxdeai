// Offline check of the executor side, no model: same servers as run.mjs.
import { core, guard, fixture, AUDIENCE, action } from "./common.mjs";
import { createServer } from "node:http";
const TOKEN = "t".repeat(32); let hits = [];
const up = guard.createProtectedUpstreamHttpServer({ path: "/write", expectedToken: TOKEN, execute: async (p) => { hits.push(p?.value ?? p?.params?.value); return { ok: true }; } });
const gw = guard.createPepGatewayHttpServer({ expectedAudience: AUDIENCE, trustedAuthorizationAuthorities: [{ issuer: fixture.DEMO_ISSUER, policyId: "demo-policy-v1" }], trustedKeySets: [fixture.DEMO_KEYSET], internalExecutorToken: TOKEN, replayProtection: { mode: "process-local" }, executeUpstream: guard.createHttpUpstreamExecutor({ port: 28788, path: "/write" }) });
await new Promise((r) => up.listen(28788, "127.0.0.1", r)); await new Promise((r) => gw.listen(28787, "127.0.0.1", r));
const send = async (value, authFor) => {
  const authorization = authFor ? fixture.makeAuthorization({ action: action(authFor), authId: `a_${Math.random()}` }) : null;
  hits = [];
  const r = await fetch("http://127.0.0.1:28787/execute", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ action: action(value), authorization }) });
  const b = await r.json(); console.log(`send ${value} with auth for ${authFor ?? "none"}: ${r.status} ${b.decision} ${b.reason ?? ""} upstream=[${hits}]`);
};
await send("orig", "orig"); await send("b", "orig"); await send("b", null); await send("a", "a");
up.close(); gw.close();
