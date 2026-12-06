import type { InlineExtension } from "../core/extensions/types.ts";
import codemodeExtension from "./codemode/index.ts";
import { loadDataFlowExtension } from "./data-flow.lazy.ts";
import llamaExtension from "./llama/index.ts";
import mcpExtension from "./mcp/index.ts";
import { loadThreatModelExtension } from "./threat-model.lazy.ts";
import toolSearchExtension from "./tool-search/index.ts";

export const builtInExtensions: InlineExtension[] = [
	{ name: "llama.cpp", factory: llamaExtension, builtin: true },
	// Lazy: their modules load only when the built-in is enabled, so a disabled one and commands that start
	// no session (such as `pi --help` without extensions) do not pay for them.
	{ name: "data-flow", factory: async (pi) => (await loadDataFlowExtension()).default(pi), builtin: true },
	{ name: "threat-model", factory: async (pi) => (await loadThreatModelExtension()).default(pi), builtin: true },
	// Replaceable: an extension that registers `codemode`, `tool_search`, or `/mcp` (such as a third-party
	// MCP extension) takes over instead of running alongside the built-in one.
	{ name: "codemode", factory: codemodeExtension, replaceable: true, builtin: true },
	{ name: "tool-search", factory: toolSearchExtension, replaceable: true, builtin: true },
	{ name: "mcp", factory: mcpExtension, replaceable: true, builtin: true },
];
