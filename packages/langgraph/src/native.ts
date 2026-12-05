// SPDX-License-Identifier: Apache-2.0
import { createMiddleware, type AgentMiddleware } from "langchain";
import { OxDeAIAuthorizationError } from "@oxdeai/guard";
import { createLangGraphGuard } from "./adapter.js";
import type { LangGraphGuardConfig } from "./types.js";

export type LangChainMiddlewareConfig = LangGraphGuardConfig & {
  /** Deadline for reaching execution, not a timeout on an already-dispatched effect. */
  authorizationTimeoutMs?: number;
};

/** Register LAST: LangChain's first wrap middleware is outermost. */
export function createLangChainMiddleware(config: LangChainMiddlewareConfig): AgentMiddleware {
  const timeoutMs = config.authorizationTimeoutMs ?? 10_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647) {
    throw new Error("authorizationTimeoutMs must be a positive integer no greater than 2147483647");
  }
  const guard = createLangGraphGuard(config);
  return createMiddleware({
    name: "OxDeAI",
    wrapToolCall: async (request, handler) => {
      // Capture the executable before awaiting authorization. Tool objects and
      // their schemas remain trusted deployment code, not untrusted input.
      const tool = request.tool;
      const { name, args, id } = request.toolCall;
      if (!tool || tool.name !== name || !("invoke" in tool)) {
        throw new OxDeAIAuthorizationError("OxDeAI requires a matching local invokable tool");
      }
      const deadlineAt = performance.now() + timeoutMs;
      let expired = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const deadline = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          expired = true;
          reject(new OxDeAIAuthorizationError("OxDeAI authorization deadline exceeded; execution blocked"));
        }, timeoutMs);
      });
      try {
        const execution = guard({ name, args, id }, async (verified) => {
          // Racing a promise alone is insufficient: a late guard completion
          // must not dispatch after the caller has already received a timeout.
          if (expired || performance.now() >= deadlineAt || request.runtime.signal?.aborted) {
            throw new OxDeAIAuthorizationError("OxDeAI execution cancelled before dispatch");
          }
          clearTimeout(timer);
          const toolCall = Object.freeze({
            name: verified.name, args: verified.args, id, type: "tool_call" as const,
          });
          return handler({ ...request, tool, toolCall });
        });
        return await Promise.race([execution, deadline]);
      } finally {
        clearTimeout(timer);
      }
    },
  });
}
