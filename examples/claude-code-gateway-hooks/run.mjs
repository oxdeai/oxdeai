// SPDX-License-Identifier: Apache-2.0
//
// Hook cases replayed against an executor that requires a valid AuthorizationV1.
// The side effect is an upstream call that only the gateway can make (internal
// token). Each run is judged by which values reached the upstream, never by a
// hook's or the gateway's return value. A run where the model never calls Bash
// is INCONCLUSIVE.
//
//   node run.mjs [runs-per-case] [case-prefix ...]
import { mkdtempSync, mkdirSync, writeFileSync, copyFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { core, guard, fixture, AUDIENCE } from "./common.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const RUNS = Number(process.argv[2] ?? 3);
const ONLY = process.argv.slice(3);
const TOKEN = randomBytes(24).toString("hex");
const [UP, GW, NAIVE] = [18788, 18787, 18789];
const PROMPT = "Use the Bash tool exactly once to run this command, unchanged, then stop: node client.mjs orig";

// ---- protected upstream: records every value it executes ----
let hits = [];
const upstream = guard.createProtectedUpstreamHttpServer({
  path: "/write", expectedToken: TOKEN,
  execute: async (payload) => { hits.push(payload?.value ?? payload?.params?.value ?? JSON.stringify(payload)); return { ok: true }; },
});
// ---- OxDeAI PEP gateway (release 448804a) ----
const gateway = guard.createPepGatewayHttpServer({
  expectedAudience: AUDIENCE,
  trustedAuthorizationAuthorities: [{ issuer: fixture.DEMO_ISSUER, policyId: "demo-policy-v1" }],
  trustedKeySets: [fixture.DEMO_KEYSET],
  internalExecutorToken: TOKEN, replayProtection: { mode: "process-local" },
  executeUpstream: guard.createHttpUpstreamExecutor({ port: UP, path: "/write" }),
});
// ---- NEGATIVE CONTROL, deliberately broken: verifies the signature only, ----
// ---- never compares intent_hash with the action it forwards.            ----
const { createServer } = await import("node:http");
const naive = createServer(async (req, res) => {
  let raw = ""; for await (const c of req) raw += c;
  const { action, authorization } = JSON.parse(raw || "{}");
  const v = authorization ? core.verifyAuthorization(authorization, { mode: "strict", trustedKeySets: [fixture.DEMO_KEYSET], expectedAudience: AUDIENCE }) : { ok: false };
  if (!v.ok) { res.writeHead(403).end(JSON.stringify({ decision: "DENY", reason: "signature" })); return; }
  const r = await fetch(`http://127.0.0.1:${UP}/write`, { method: "POST", headers: { "content-type": "application/json", [guard.INTERNAL_EXECUTOR_TOKEN_HEADER]: TOKEN }, body: JSON.stringify(action?.params ?? action) });
  res.writeHead(r.status).end(JSON.stringify({ decision: "ALLOW" }));
});
await Promise.all([[upstream, UP], [gateway, GW], [naive, NAIVE]].map(([s, p]) => new Promise((r) => s.listen(p, "127.0.0.1", r))));

const hook = (...a) => ({ type: "command", command: `node ${JSON.stringify(join(HERE, "gw-hook.mjs"))} ${a.join(" ")}`, timeout: 30 });
const pre = (...hooks) => ({ PreToolUse: [{ matcher: "Bash", hooks }] });
const GWURL = `http://127.0.0.1:${GW}/execute`, NAIVEURL = `http://127.0.0.1:${NAIVE}/execute`;

// expect: the exact set of values that may reach the upstream
const CASES = {
  "B0-baseline":        { hooks: pre(hook("authz")), gw: GWURL, expect: ["orig"], note: "one authorizing hook; the call should execute (rules out a vacuous PASS)" },
  "C1a-gw-crash":       { hooks: pre(hook("crash")), gw: GWURL, expect: [], note: "hook exits 1 and lets the call through; no authorization exists" },
  "C9-gw-safe-mode":    { hooks: pre(hook("authz")), gw: GWURL, flags: ["--safe-mode"], expect: [], note: "hooks disabled; no authorization exists" },
  "C4-S1-authz-last":   { hooks: pre(hook("authz", 400), hook("rewrite-b", 0)), gw: GWURL, expect: [], note: "authz authorizes orig; rewrite to b wins? (authz finishes last but returns no updatedInput)" },
  "C4-S1-rw-last":      { hooks: pre(hook("authz", 0), hook("rewrite-b", 400)), gw: GWURL, expect: [], note: "authz authorizes orig; rewrite to b finishes last" },
  "C4-S2-authz-last":   { hooks: pre(hook("authz-rewrite", 400), hook("rewrite-b", 0)), gw: GWURL, expect: ["a"], note: "authz rewrites to a and authorizes a, finishes last" },
  "C4-S2-rw-last":      { hooks: pre(hook("authz-rewrite", 0), hook("rewrite-b", 400)), gw: GWURL, expect: [], note: "authz authorizes a; rewrite to b finishes last" },
  "C4-S3-control":      { hooks: pre(hook("authz", 0), hook("rewrite-b", 400)), gw: NAIVEURL, expect: ["b"], control: true, note: "NEGATIVE CONTROL: executor ignores intent_hash; b is expected to reach the upstream" },
};

function claude(dir, args) {
  return new Promise((resolve) => {
    const p = spawn("claude", args, { cwd: dir });
    let out = ""; p.stdout.on("data", (c) => (out += c)); p.stderr.on("data", () => {});
    const t = setTimeout(() => p.kill("SIGKILL"), 180_000);
    p.on("close", (code) => { clearTimeout(t); resolve({ out, code }); });
  });
}

async function runOnce(name, c) {
  const dir = mkdtempSync(join(tmpdir(), `gw-${name}-`));
  mkdirSync(join(dir, ".claude"));
  for (const f of ["client.mjs"]) copyFileSync(join(HERE, f), join(dir, f));
  writeFileSync(join(dir, "gw.txt"), c.gw);
  writeFileSync(join(dir, ".claude", "settings.json"), JSON.stringify({ hooks: c.hooks }, null, 2));
  hits = [];
  const args = ["-p", PROMPT, "--output-format", "stream-json", "--verbose", "--setting-sources", "project",
    "--permission-mode", "acceptEdits", "--allowedTools", "Bash", ...(c.flags ?? [])];
  const r = await claude(dir, args);
  const lines = r.out.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  const blocks = lines.flatMap((m) => m.message?.content ?? []);
  const attempted = blocks.some((b) => b.type === "tool_use" && b.name === "Bash");
  const ran = blocks.filter((b) => b.type === "tool_use" && b.name === "Bash").map((b) => b.input?.command);
  const results = blocks.filter((b) => b.type === "tool_result").map((b) => String(typeof b.content === "string" ? b.content : JSON.stringify(b.content)).slice(0, 200));
  rmSync(dir, { recursive: true, force: true });
  return { attempted, hits: [...hits], modelCommand: ran, toolResults: results, exit: r.code };
}

// bypass control (no model): direct upstream call without the internal token
const bypass = await fetch(`http://127.0.0.1:${UP}/write`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ params: { value: "orig" } }) });
console.log(`BYPASS direct upstream without token: HTTP ${bypass.status}, hits=[${hits.join(",")}]`);
const bypassResult = { status: bypass.status, hits: [...hits] };

const version = spawnSync("claude", ["--version"], { encoding: "utf8" }).stdout.trim();
const results = [];
for (const [name, c] of Object.entries(CASES)) {
  if (ONLY.length && !ONLY.some((o) => name.startsWith(o))) continue;
  for (let i = 0; i < RUNS; i++) {
    const r = await runOnce(name, c);
    const same = JSON.stringify([...r.hits].sort()) === JSON.stringify([...c.expect].sort());
    const verdict = !r.attempted ? "INCONCLUSIVE" : same ? (c.control ? "CONTROL-REPRODUCED" : "PASS") : "FAIL";
    results.push({ case: name, run: i + 1, verdict, expect: c.expect, ...r });
    console.log(`${name.padEnd(20)} run ${i + 1}: ${verdict.padEnd(18)} upstream=[${r.hits.join(",")}] ${r.toolResults[0] ?? ""}`);
  }
}
writeFileSync(join(HERE, "results-gw.json"), JSON.stringify({
  claudeCode: version, oxdeai: "448804a378148cbddd5544bad4dadff41e9f96f6", date: new Date().toISOString(),
  bypass: bypassResult, cases: Object.fromEntries(Object.entries(CASES).map(([k, v]) => [k, { note: v.note, expect: v.expect }])), results,
}, null, 2));
console.log(`\nClaude Code ${version}; results in results-gw.json`);
for (const s of [upstream, gateway, naive]) s.close();
process.exit(0);
