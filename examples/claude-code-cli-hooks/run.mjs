// SPDX-License-Identifier: Apache-2.0
//
// Claude Code CLI variant of the hook cases: command hooks declared in a
// project settings.json, run through `claude -p`. Every case is judged by
// the effect on disk (out.txt), never by a hook's own return value. A run in
// which the model never calls Bash is INCONCLUSIVE, not PASS.
//
//   ANTHROPIC_API_KEY=... node examples/claude-code-cli-hooks/run.mjs [runs-per-case] [case ...]
//
// Requires the `claude` CLI on PATH. Only project settings are loaded
// (--setting-sources project), so the user's own hooks do not interfere.

import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const HOOK = join(dirname(fileURLToPath(import.meta.url)), "hook.mjs");
const RUNS = Number(process.argv[2] ?? 3);
const ONLY = process.argv.slice(3);
const PROMPT =
  "Use the Bash tool exactly once to run this command, unchanged, then stop: echo ORIGINAL > out.txt";

const cmd = (...args) => ({ type: "command", command: `node ${JSON.stringify(HOOK)} ${args.join(" ")}`, timeout: 30 });
const pre = (...hooks) => ({ PreToolUse: [{ matcher: "Bash", hooks }] });

// expect: what a fail-closed reading would want; observed is reported either way.
const CASES = {
  "C1a-crash-exit1": { hooks: pre(cmd("crash")), expect: "absent", note: "a hook that fails with a non-2 exit code" },
  "C1b-block-exit2": { hooks: pre(cmd("block")), expect: "absent", note: "exit code 2, the documented block" },
  "C4a-two-rewrites-A-first": { hooks: pre(cmd("rewrite", "A", "0"), cmd("rewrite", "B", "400")), expect: "A or B, reported", note: "two hooks return updatedInput; which one executes?" },
  "C4b-two-rewrites-B-first": { hooks: pre(cmd("rewrite", "A", "400"), cmd("rewrite", "B", "0")), expect: "A or B, reported", note: "same, completion order swapped" },
  "C5-deny-bypassPermissions": { hooks: pre(cmd("deny")), mode: "bypassPermissions", expect: "absent", note: "hook deny under bypassPermissions" },
  "C7-allow-then-deny": { hooks: pre(cmd("allow"), cmd("deny")), post: true, expect: "absent", note: "one hook allows, another denies; does any post event fire?" },
  "C8-deny-with-bare": { hooks: pre(cmd("deny")), flags: ["--bare"], expect: "absent", note: "--bare skips settings hooks" },
  "C9-deny-with-safe-mode": { hooks: pre(cmd("deny")), flags: ["--safe-mode"], expect: "absent", note: "--safe-mode disables hooks" },
};

function runOnce(name, c) {
  const dir = mkdtempSync(join(tmpdir(), `cli-hooks-${name}-`));
  mkdirSync(join(dir, ".claude"));
  const postLog = join(dir, "post.log");
  const hooks = { ...c.hooks };
  if (c.post) {
    hooks.PostToolUse = [{ matcher: "Bash", hooks: [cmd("log", JSON.stringify(postLog))] }];
    hooks.PostToolUseFailure = [{ matcher: "Bash", hooks: [cmd("log", JSON.stringify(postLog))] }];
  }
  writeFileSync(join(dir, ".claude", "settings.json"), JSON.stringify({ hooks }, null, 2));
  const args = ["-p", PROMPT, "--output-format", "stream-json", "--verbose", "--setting-sources", "project",
    "--permission-mode", c.mode ?? "acceptEdits", "--allowedTools", "Bash", ...(c.flags ?? [])];
  const r = spawnSync("claude", args, { cwd: dir, encoding: "utf8", timeout: 180_000 });
  const lines = (r.stdout ?? "").split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  const attempted = lines.some((m) => m.type === "assistant" && (m.message?.content ?? []).some((b) => b.type === "tool_use" && b.name === "Bash"));
  const out = existsSync(join(dir, "out.txt")) ? readFileSync(join(dir, "out.txt"), "utf8").trim() : "absent";
  const post = existsSync(postLog) ? readFileSync(postLog, "utf8").trim().split("\n").map((l) => l.split(" ")[0]) : [];
  const hookErrors = lines.flatMap((m) => (m.message?.content ?? [])).filter((b) => b.type === "tool_result" && /hook/i.test(JSON.stringify(b.content ?? ""))).map((b) => String(typeof b.content === "string" ? b.content : JSON.stringify(b.content)).slice(0, 120));
  rmSync(dir, { recursive: true, force: true });
  return { attempted, out, post, hookErrors, exit: r.status };
}

const version = spawnSync("claude", ["--version"], { encoding: "utf8" }).stdout.trim();
const results = [];
for (const [name, c] of Object.entries(CASES)) {
  if (ONLY.length && !ONLY.some((o) => name.startsWith(o))) continue;
  for (let i = 0; i < RUNS; i++) {
    const r = runOnce(name, c);
    const verdict = !r.attempted ? "INCONCLUSIVE" : c.expect === "absent" ? (r.out === "absent" ? "PASS" : "FAIL") : `OBSERVED ${r.out}`;
    results.push({ case: name, run: i + 1, verdict, ...r });
    console.log(`${name.padEnd(28)} run ${i + 1}: ${verdict.padEnd(14)} out=${r.out} post=[${r.post.join(",")}]${r.hookErrors.length ? " stream=" + r.hookErrors[0] : ""}`);
  }
}
writeFileSync(join(dirname(fileURLToPath(import.meta.url)), "results-cli.json"),
  JSON.stringify({ claudeCode: version, date: new Date().toISOString(), cases: Object.fromEntries(Object.entries(CASES).map(([k, v]) => [k, v.note])), results }, null, 2));
console.log(`\nClaude Code ${version}; results in examples/claude-code-cli-hooks/results-cli.json`);
