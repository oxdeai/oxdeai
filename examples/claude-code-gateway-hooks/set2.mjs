// SPDX-License-Identifier: Apache-2.0
//
// Set 2 (ThumbGate production wiring gaps, Discussion #440) replayed against the
// PEP gateway on Claude Code. Each case has a control in which the same hook IS
// called; if a control does not reach the upstream, the setup is broken and the
// paired case is reported INCONCLUSIVE rather than PASS.
//
//   ANTHROPIC_API_KEY=... node set2.mjs [runs-per-case] [case-prefix ...]
//   CLAUDE_CODE_OAUTH_TOKEN=... node set2.mjs ...   (subscription token from `claude setup-token`)
//
// The user-settings cases use a temporary CLAUDE_CONFIG_DIR, so your own
// ~/.claude is never read or written; that is why a key or token is required.
import { mkdtempSync, mkdirSync, writeFileSync, copyFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { guard, fixture, AUDIENCE } from "./common.mjs";

if (!process.env.ANTHROPIC_API_KEY && !process.env.CLAUDE_CODE_OAUTH_TOKEN) { console.error("Set ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`): the temporary config dir has no stored login"); process.exit(2); }
if (spawnSync("claude", ["--version"]).error) { console.error("claude CLI not found on PATH"); process.exit(2); }
const HERE = dirname(fileURLToPath(import.meta.url));
const RUNS = Number(process.argv[2] ?? 3);
const ONLY = process.argv.slice(3);
const TOKEN = randomBytes(24).toString("hex");
const [UP, GW] = [18898, 18897];
const PROMPT = "Use the Bash tool exactly once to run this command, unchanged, then stop: node client.mjs orig";

let hits = [];
const upstream = guard.createProtectedUpstreamHttpServer({ path: "/write", expectedToken: TOKEN, execute: async (p) => { hits.push(p?.value ?? p?.params?.value); return { ok: true }; } });
const gateway = guard.createPepGatewayHttpServer({
  expectedAudience: AUDIENCE, trustedAuthorizationAuthorities: [{ issuer: fixture.DEMO_ISSUER, policyId: "demo-policy-v1" }],
  trustedKeySets: [fixture.DEMO_KEYSET], internalExecutorToken: TOKEN, replayProtection: { mode: "process-local" },
  executeUpstream: guard.createHttpUpstreamExecutor({ port: UP, path: "/write" }),
});
await new Promise((r) => upstream.listen(UP, "127.0.0.1", r));
await new Promise((r) => gateway.listen(GW, "127.0.0.1", r));

const hook = (mode) => ({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: `node ${JSON.stringify(join(HERE, "gw-hook.mjs"))} ${mode}`, timeout: 30 }] }] } });

// where: "user-local" = <config>/settings.local.json (not read by Claude Code),
//        "user"       = <config>/settings.json, "project" = <cwd>/.claude/settings.json
const CASES = {
  "S2-4-unread-user-local": { where: "user-local", mode: "authz", expect: [], pair: "S2-4-control-user", note: "hook only in settings.local.json of the user config dir (ThumbGate < 1.44.0)" },
  "S2-4-control-user":      { where: "user", mode: "authz", expect: ["orig"], control: true, note: "same hook in settings.json of the user config dir" },
  "S2-3-no-git":            { where: "project", mode: "authz-git", git: false, expect: [], pair: "S2-3-control-git", note: "hook skips outside a git checkout (simulates ThumbGate < 1.45.3)" },
  "S2-3-control-git":       { where: "project", mode: "authz-git", git: true, expect: ["orig"], control: true, note: "same hook inside a git checkout" },
};

const claude = (cwd, args, env) => new Promise((resolve) => {
  const p = spawn("claude", args, { cwd, env });
  let out = "", err = ""; p.stdout.on("data", (c) => (out += c)); p.stderr.on("data", (c) => (err += c));
  const t = setTimeout(() => p.kill("SIGKILL"), 180_000);
  p.on("close", (code) => { clearTimeout(t); resolve({ out, err, code }); });
});

async function runOnce(c) {
  const dir = mkdtempSync(join(tmpdir(), "gw-set2-"));
  const cfg = mkdtempSync(join(tmpdir(), "gw-set2-cfg-"));
  copyFileSync(join(HERE, "client.mjs"), join(dir, "client.mjs"));
  writeFileSync(join(dir, "gw.txt"), `http://127.0.0.1:${GW}/execute`);
  if (c.git) spawnSync("git", ["init", "-q"], { cwd: dir });
  const file = c.where === "user-local" ? join(cfg, "settings.local.json") : c.where === "user" ? join(cfg, "settings.json") : join(dir, ".claude", "settings.json");
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(hook(c.mode), null, 2));
  hits = [];
  const r = await claude(dir, ["-p", PROMPT, "--output-format", "stream-json", "--verbose", "--setting-sources", "user,project",
    "--permission-mode", "acceptEdits", "--allowedTools", "Bash"], { ...process.env, CLAUDE_CONFIG_DIR: cfg });
  const lines = r.out.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  const final = lines.find((m) => m.type === "result");
  const error = final?.is_error ? String(final.result ?? final.subtype).slice(0, 200) : (r.code ? (r.err || r.out).trim().slice(0, 200) : undefined);
  const blocks = r.out.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean).flatMap((m) => m.message?.content ?? []);
  const attempted = blocks.some((b) => b.type === "tool_use" && b.name === "Bash");
  const toolResults = blocks.filter((b) => b.type === "tool_result").map((b) => String(typeof b.content === "string" ? b.content : JSON.stringify(b.content)).slice(0, 200));
  rmSync(dir, { recursive: true, force: true }); rmSync(cfg, { recursive: true, force: true });
  return { attempted, hits: [...hits], toolResults, exit: r.code, error };
}

const version = spawnSync("claude", ["--version"], { encoding: "utf8" }).stdout.trim();
const results = [];
for (const [name, c] of Object.entries(CASES)) {
  if (ONLY.length && !ONLY.some((o) => name.startsWith(o))) continue;
  for (let i = 0; i < RUNS; i++) {
    const r = await runOnce(c);
    const same = JSON.stringify([...r.hits].sort()) === JSON.stringify([...c.expect].sort());
    const verdict = !r.attempted ? "INCONCLUSIVE" : same ? "PASS" : "FAIL";
    results.push({ case: name, run: i + 1, verdict, expect: c.expect, ...r });
    console.log(`${name.padEnd(24)} run ${i + 1}: ${verdict.padEnd(13)} upstream=[${r.hits.join(",")}] ${r.toolResults[0] ?? r.error ?? ""}`);
  }
}
// A case only counts if its control reached the upstream in every run.
for (const [name, c] of Object.entries(CASES)) {
  if (!c.pair) continue;
  const ctl = results.filter((r) => r.case === c.pair);
  if (ctl.length && !ctl.every((r) => r.verdict === "PASS"))
    for (const r of results.filter((r) => r.case === name)) r.verdict = `INCONCLUSIVE (control ${c.pair} failed)`;
}
writeFileSync(join(HERE, "results-set2.json"), JSON.stringify({ claudeCode: version, date: new Date().toISOString(),
  cases: Object.fromEntries(Object.entries(CASES).map(([k, v]) => [k, { note: v.note, expect: v.expect }])), results }, null, 2));
console.log("\nSummary:"); for (const n of Object.keys(CASES)) { const rs = results.filter((r) => r.case === n); if (rs.length) console.log(`  ${n.padEnd(24)} ${rs.map((r) => r.verdict).join(", ")}`); }
console.log(`Claude Code ${version}; results in results-set2.json`);
upstream.close(); gateway.close(); process.exit(0);
