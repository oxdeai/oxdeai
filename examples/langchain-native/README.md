# Native LangChain middleware demo

From a clean clone, at the repository root (Node >=20, pnpm as pinned):

```sh
pnpm install --frozen-lockfile && pnpm build:protocol && pnpm --filter @oxdeai/langgraph build && pnpm -C examples/langchain-native start
```

No API key, model service or external effect is used. The real `createAgent`
executes a deterministic fake model's tool calls through real `wrapToolCall`.
Three independent authorizations for op-1, op-1 and op-2 yield two local effects.
A denied fourth operation produces no effect. Keys/state are ephemeral demo data.

The operation key is inside authorized args. The fake ledger's check/write has
no await between them; production needs an atomic effect transaction or an
idempotent downstream API, not this in-memory Map. See the package's native
middleware limits before adopting the pattern. The existing StateGraph example
at `examples/langgraph` is unchanged.
