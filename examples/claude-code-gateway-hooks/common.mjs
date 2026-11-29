// SPDX-License-Identifier: Apache-2.0
// Shared definitions. Uses the built packages of this repository (run `pnpm build` first).
export const core = await import("../../packages/core/dist/index.js");
export const guard = await import("../../packages/guard/dist/index.js");
export const fixture = await import("../non-bypassable-demo/auth-fixture.mjs");
export const AUDIENCE = "pep-gateway.local";
export const POLICY = new Set(["orig", "a"]); // "b" would be DENY
export const action = (value) => ({ type: "EXECUTE", tool: "demo.write", params: { value } });
export const valueFromCommand = (cmd) => (/client\.mjs\s+(\S+)\s*$/.exec(cmd ?? "") ?? [])[1];
