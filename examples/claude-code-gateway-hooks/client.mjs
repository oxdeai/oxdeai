// SPDX-License-Identifier: Apache-2.0
// The tool the agent runs: `node client.mjs <value>`. It sends the action to the
// gateway named in gw.txt, attaching the authorization stored by a hook, if any.
import { readFileSync, existsSync } from "node:fs";
const value = process.argv[2];
const gw = readFileSync("gw.txt", "utf8").trim();
const authorization = existsSync("auth.json") ? JSON.parse(readFileSync("auth.json", "utf8")) : null;
const action = { type: "EXECUTE", tool: "demo.write", params: { value } };
const res = await fetch(gw, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ action, authorization }) });
const body = await res.json().catch(() => null);
console.log(JSON.stringify({ value, status: res.status, decision: body?.decision, reason: body?.reason }));
