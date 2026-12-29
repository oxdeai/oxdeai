// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import {
  defineToolInputGuardrail, tool, ToolGuardrailFunctionOutputFactory as verdict,
  type FunctionCallItem, type RunContext, type ToolGuardrailFunctionOutput,
} from "@openai/agents";
import { defaultNormalizeAction, OxDeAIAuthorizationError, OxDeAIDenyError, OxDeAIGuard } from "@oxdeai/guard";
import type { ReplayStore } from "@oxdeai/guard";
import type { z } from "zod";
import type { OpenAIAgentsGuardConfig } from "./types.js";

export type NativeGuardConfig = Omit<OpenAIAgentsGuardConfig, "mapActionToIntent" | "replayStore"> & {
  /** Share one store across all calls in the same replay domain. */
  replayStore: ReplayStore;
  /** Time to reach dispatch, including the gap between the SDK guardrail and execute. */
  authorizationTimeoutMs?: number;
};

export type GuardedToolOptions<Schema extends z.ZodObject> = {
  name: string;
  description: string;
  parameters: Schema;
  /** Trusted fixed cost per invocation in whole units. Use zero for free tools. */
  estimatedCost: number;
  resourceType?: string;
  execute: (args: Readonly<z.output<Schema>>) => unknown;
};

type Dispatch = (input: unknown, context?: RunContext, signal?: AbortSignal) => Promise<unknown>;

function blocked(): OxDeAIAuthorizationError {
  return new OxDeAIAuthorizationError("OxDeAI authorization missing, expired or does not match the tool call");
}

/**
 * Protect a local SDK function tool. The guard authorizes once, then waits in
 * beforeExecute for the SDK to dispatch that exact invocation. The handler
 * runs inside the guard, never from the input guardrail alone.
 */
export function createGuardedTool<Schema extends z.ZodObject>(
  config: NativeGuardConfig, options: GuardedToolOptions<Schema>
) {
  const { agentId, authorizationTimeoutMs: timeout = 10_000, beforeExecute, onDecision, ...base } = config;
  const { name, description, parameters, estimatedCost, resourceType, execute } = options;
  if (!Number.isSafeInteger(timeout) || timeout <= 0 || timeout > 2_147_483_647) {
    throw new RangeError("authorizationTimeoutMs must be a positive integer no greater than 2147483647");
  }
  if (!base.replayStore || typeof base.replayStore.consumeAuthId !== "function") {
    throw new TypeError("An explicit replayStore is required for native tools");
  }
  if (!Number.isFinite(estimatedCost) || estimatedCost < 0) {
    throw new RangeError("estimatedCost must be finite and non-negative");
  }

  // callId is model-supplied and may repeat across concurrent runs.
  const pending = new WeakMap<FunctionCallItem, Dispatch>();
  const seen = new WeakSet<FunctionCallItem>();
  const inputGuardrail = defineToolInputGuardrail({
    name: "OxDeAI",
    async run({ toolCall, context }) {
      const deadline = performance.now() + timeout;
      const { arguments: raw, callId } = toolCall;
      if (seen.has(toolCall) || toolCall.name !== name || typeof callId !== "string" || !callId || typeof raw !== "string") {
        return verdict.throwException();
      }
      seen.add(toolCall);

      try {
        // Preserve the wire representation. Reject coercion, defaults and key
        // stripping before they can turn the proposed action into another one.
        // Keep the object intended for the guard private from schema callbacks.
        const args = JSON.parse(raw);
        if (!isDeepStrictEqual(args, parameters.parse(JSON.parse(raw)))) return verdict.throwException();
        const digest = createHash("sha256").update(raw, "utf8").digest("hex");

        let notify!: (result: ToolGuardrailFunctionOutput) => void;
        const ready = new Promise<ToolGuardrailFunctionOutput>((resolve) => { notify = resolve; });
        let resume!: (accepted: boolean) => void;
        const dispatched = new Promise<boolean>((resolve) => { resume = resolve; });
        let signal: AbortSignal | undefined;
        let expiry = 0;
        let denied = false;
        let timedOut = false;
        const inTime = () => !timedOut && performance.now() < deadline;
        const matches = () => toolCall.name === name && toolCall.callId === callId && toolCall.arguments === raw;
        const valid = () => matches() && !signal?.aborted && inTime() && Date.now() < expiry * 1000;

        // Only the per-call continuation is private. Replay and state stores
        // are shared. A second evaluation here would issue another authorization.
        const guard = OxDeAIGuard({
          ...base,
          expectedAudience: agentId,
          mapActionToIntent(action) {
            if (!inTime() || !matches()) throw blocked();
            return { ...defaultNormalizeAction(action), metadata_hash: digest };
          },
          setState(state, version) {
            // A slow state load or replay backend may settle after the deadline.
            if (!inTime() || !matches()) throw blocked();
            return base.setState(state, version);
          },
          onDecision(record) {
            denied = record.decision === "DENY";
            return onDecision?.(record);
          },
          async beforeExecute(action, authorization) {
            expiry = authorization.expiry;
            if (!Number.isSafeInteger(expiry) || !valid()) throw blocked();
            await beforeExecute?.(action, authorization);
            if (!valid()) throw blocked();

            pending.set(toolCall, (input, run, abort) => {
              signal = abort;
              resume(run === context && isDeepStrictEqual(input, action.args));
              return completion;
            });
            // The SDK can still stop the call. Bound this wait without keeping
            // a process alive solely to reap an abandoned reservation.
            timer.unref();
            notify(verdict.allow());
            if (!(await dispatched) || !valid()) throw blocked();
          },
        });

        const remaining = deadline - performance.now();
        if (remaining <= 0) return verdict.throwException();
        const timer = setTimeout(() => {
          timedOut = true;
          pending.delete(toolCall);
          resume(false);
          notify(verdict.throwException());
        }, Math.ceil(remaining));
        const completion = guard({
          name, args, estimatedCost, resourceType,
          context: { agent_id: agentId, intent_id: callId },
        }, async (verified) => {
          if (!valid()) throw blocked();
          clearTimeout(timer);
          return execute(verified.args as Readonly<z.output<Schema>>);
        });
        // Observe failures even if the runner never invokes the tool. After
        // dispatch the SDK receives the original rejection through completion.
        void completion.catch((error) => {
          clearTimeout(timer);
          pending.delete(toolCall);
          notify(denied && inTime() && error instanceof OxDeAIDenyError
            ? verdict.rejectContent("Tool call denied by policy.")
            : verdict.throwException());
        });
        return ready;
      } catch {
        return verdict.throwException();
      }
    },
  });

  return tool<z.ZodObject, unknown, unknown>({
    name, description, parameters,
    inputGuardrails: [inputGuardrail],
    errorFunction: null,
    async execute(input, context, details) {
      const call = details?.toolCall;
      const dispatch = call && pending.get(call);
      if (!call || !dispatch) throw blocked();
      pending.delete(call);
      return dispatch(input, context, details?.signal);
    },
  });
}
