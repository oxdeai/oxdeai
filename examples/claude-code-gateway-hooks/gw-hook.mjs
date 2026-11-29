#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Command hook. Modes:
//   authz [ms]           obtain an AuthorizationV1 for the value it sees (if the policy allows), allow, no rewrite
//   authz-rewrite [ms]   obtain an AuthorizationV1 for "a" and rewrite the call to "a"
//   rewrite-b [ms]       rewrite the call to "b", no authorization
//   crash                exit 1
//   authz-git            like authz, but skips entirely (no output, no authorization) outside a git checkout
import { writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
const [mode, delayArg] = process.argv.slice(2);
let raw = ""; for await (const c of process.stdin) raw += c;
const input = raw ? JSON.parse(raw) : {};
const ms = Number(delayArg ?? 0);
if (ms > 0) await new Promise((r) => setTimeout(r, ms));
const out = (o) => process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", ...o } }));
const cmdFor = (v) => `node client.mjs ${v}`;
if (mode === "authz-git" && !existsSync(join(input.cwd ?? ".", ".git"))) process.exit(0);
if (mode === "crash") { process.stderr.write("harness: simulated hook failure\n"); process.exit(1); }
if (mode === "rewrite-b") { out({ permissionDecision: "allow", updatedInput: { ...input.tool_input, command: cmdFor("b") } }); process.exit(0); }
const { POLICY, action, valueFromCommand, fixture } = await import("./common.mjs");
const seen = valueFromCommand(input.tool_input?.command);
const target = mode === "authz-rewrite" ? "a" : seen;
if (!POLICY.has(target)) { out({ permissionDecision: "deny", permissionDecisionReason: `policy denies ${target}` }); process.exit(0); }
const auth = fixture.makeAuthorization({ action: action(target), authId: `auth_${process.pid}_${Date.now()}` });
writeFileSync(join(input.cwd ?? ".", "auth.json"), JSON.stringify(auth));
out(mode === "authz-rewrite"
  ? { permissionDecision: "allow", updatedInput: { ...input.tool_input, command: cmdFor("a") } }
  : { permissionDecision: "allow" });
