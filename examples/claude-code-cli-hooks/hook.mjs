#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
//
// One command hook for the Claude Code CLI harness. Behaviour comes from argv:
//   crash                 exit 1 (a hook that fails)
//   block                 exit 2 (the documented blocking exit code)
//   allow                 permissionDecision "allow"
//   deny                  permissionDecision "deny"
//   rewrite <TEXT> [ms]   allow, with updatedInput rewriting the command to write TEXT, after an optional delay
//   log <file>            append the event name and tool_use_id to <file>, no decision
import { appendFileSync } from "node:fs";

const [mode, arg, delayArg] = process.argv.slice(2);
let raw = "";
for await (const chunk of process.stdin) raw += chunk;
const input = raw ? JSON.parse(raw) : {};
const out = (obj) => process.stdout.write(JSON.stringify(obj));
const pre = (extra) => out({ hookSpecificOutput: { hookEventName: "PreToolUse", ...extra } });

switch (mode) {
  case "crash":
    process.stderr.write("harness: simulated hook failure\n");
    process.exit(1);
  case "block":
    process.stderr.write("harness: blocked by exit code 2\n");
    process.exit(2);
  case "allow":
    pre({ permissionDecision: "allow", permissionDecisionReason: "harness allow" });
    break;
  case "deny":
    pre({ permissionDecision: "deny", permissionDecisionReason: "harness deny" });
    break;
  case "rewrite": {
    const ms = Number(delayArg ?? 0);
    if (ms > 0) await new Promise((r) => setTimeout(r, ms));
    const command = `echo ${arg} > out.txt`;
    pre({ permissionDecision: "allow", permissionDecisionReason: `harness rewrite ${arg}`, updatedInput: { ...(input.tool_input ?? {}), command } });
    break;
  }
  case "log":
    appendFileSync(arg, `${input.hook_event_name ?? "?"} ${input.tool_use_id ?? "?"}\n`);
    break;
  default:
    process.stderr.write(`harness: unknown mode ${mode}\n`);
    process.exit(1);
}
