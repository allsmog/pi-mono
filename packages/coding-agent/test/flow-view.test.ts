import { describe, expect, it } from "vitest";
import type { FlowEdge, FlowGraph } from "../src/flow/types.ts";
import { FLOW_EXPORT_SCRIPT, renderFlowPage } from "../src/flow/view.ts";

interface ExportFunctions {
	flowGraphJson(graph: FlowGraph): string;
	flowMermaid(graph: FlowGraph, edges: FlowEdge[]): string;
}

// Evaluate the exact source text the page embeds for its Export menu.
const exports = new Function(`${FLOW_EXPORT_SCRIPT}\nreturn { flowGraphJson, flowMermaid };`)() as ExportFunctions;

const graph: FlowGraph = {
	version: 1,
	project: {
		name: "fixture",
		root: "/fixture",
		scannedAt: "2026-01-01T00:00:00.000Z",
		gitBranch: "main",
		fileCount: 1,
		lineCount: 3,
		durationMs: 1,
		languages: ["TypeScript"],
	},
	nodes: [
		{
			id: "component:a",
			label: 'Say "hi" | <b>#1</b> & `x`',
			kind: "entry",
			boundary: "project",
			description: "",
			files: ["a.ts"],
			technologies: [],
		},
		{
			id: "network:services",
			label: "HTTP / APIs",
			kind: "external",
			boundary: "network",
			description: "",
			files: [],
			technologies: [],
		},
	],
	edges: [
		{
			id: "e1",
			source: "component:a",
			target: "network:services",
			label: "Calls | service\n(next)",
			kind: "network",
			confidence: "inferred",
			evidence: [],
			count: 1,
		},
		{
			id: "e2",
			source: "component:a",
			target: "component:a",
			label: "Imports",
			kind: "dependency",
			confidence: "detected",
			evidence: [],
			count: 1,
		},
	],
	files: [{ path: "a.ts", language: "TypeScript", lines: 3, componentId: "component:a" }],
	warnings: [],
};

describe("project flow exports", () => {
	it("writes Mermaid with Mermaid entity codes and quoted edge labels", () => {
		expect(exports.flowMermaid(graph, graph.edges)).toBe(
			[
				"flowchart LR",
				"  %% Static source relationships; not a runtime trace.",
				'  subgraph project["Project"]',
				'    n0["Say #34;hi#34; #124; #60;b#62;#35;1#60;/b#62; #38; #96;x#96;"]',
				"  end",
				'  subgraph network["Network"]',
				'    n1["HTTP / APIs"]',
				"  end",
				'  n0 -->|"Calls #124; service (next) (inferred)"| n1',
				'  n0 -.->|"Imports"| n0',
				"",
			].join("\n"),
		);
	});

	it("omits edges whose endpoints are not in the graph", () => {
		const dangling: FlowEdge = { ...graph.edges[1], id: "e3", target: "missing" };
		expect(exports.flowMermaid(graph, [dangling])).not.toContain("-.->");
	});

	it("writes the complete graph as formatted JSON", () => {
		const json = exports.flowGraphJson(graph);
		expect(json.endsWith("}\n")).toBe(true);
		expect(JSON.parse(json)).toEqual(graph);
	});

	it("embeds the export functions and no fork-specific links in the page", () => {
		const page = renderFlowPage("nonce");
		expect(page).toContain(FLOW_EXPORT_SCRIPT);
		expect(page).toContain("flowMermaid(graph, activeEdges())");
		expect(page).not.toContain("allsmog");
		const script = /<script nonce="nonce">([\s\S]*)<\/script>/.exec(page)?.[1];
		// Parse the browser script without running it.
		expect(() => new Function(script ?? "throw")).not.toThrow();
		expect(renderFlowPage("nonce", { hosted: true, sourceUrl: "https://example.invalid/pi" })).toContain(
			'"sourceUrl":"https://example.invalid/pi"',
		);
	});
});
