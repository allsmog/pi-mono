import { visibleWidth } from "@earendil-works/pi-tui";
import { describe, expect, it } from "vitest";
import type { FlowGraph } from "../src/flow/types.ts";
import type { DataFlow, TrustZone } from "../src/threat-model/architecture.ts";
import type { DfdRecords } from "../src/threat-model/dfd/mermaid-compiler.ts";

const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" });

import {
	renderLevel1ZoneDfd,
	renderLevel2ScopeDfd,
	type TerminalDfdOptions,
	terminalUnsafeChars,
} from "../src/extensions/threat-model/dfd-views.ts";

const root = "scope:root";
const receive = "flow:01-receive";
const receipt = "flow:02-receipt";
const copy = "flow:03-copy";
const index = "flow:04-index";
const reviewed = "flow:05-reviewed";
const unresolved = "flow:06-unresolved";

function edge(
	id: string,
	source: string,
	target: string,
	confidence: FlowGraph["edges"][number]["confidence"] = "detected",
	kind: FlowGraph["edges"][number]["kind"] = "flow",
): FlowGraph["edges"][number] {
	return { id, source, target, label: id, kind, confidence, evidence: [], count: 1 };
}

function zone(id: string, title: string, ...flowNodeIds: string[]): TrustZone {
	return { id, title, scopeId: root, flowNodeIds, trustAssumptions: [], evidenceIds: [] };
}

function flow(
	id: string,
	title: string,
	sourceZoneId: string,
	targetZoneId: string,
	...flowEdgeIds: string[]
): DataFlow {
	return { id, title, scopeId: root, sourceZoneId, targetZoneId, flowEdgeIds, dataCategories: [], evidenceIds: [] };
}

function model(
	labels: Record<string, string>,
	edges: FlowGraph["edges"],
	trustZones: TrustZone[],
	dataFlows: DataFlow[],
) {
	const graph: FlowGraph = {
		version: 1,
		project: {
			name: "Document fixture",
			root: "/fixture",
			scannedAt: "",
			gitBranch: "",
			fileCount: 0,
			lineCount: 0,
			durationMs: 0,
			languages: [],
		},
		nodes: Object.entries(labels).map(([id, label]) => ({
			id,
			label,
			kind: "process",
			boundary: "project",
			description: "",
			files: [],
			technologies: [],
		})),
		edges,
		files: [],
		warnings: [],
	};
	const records: DfdRecords = {
		scopes: [
			{
				id: root,
				title: "Documents",
				description: "Inert projection fixture",
				flowNodeIds: Object.keys(labels),
				objectiveIds: [],
				evidenceIds: [],
			},
		],
		trustZones,
		dataFlows,
	};
	return { graph, records };
}

function documentModel() {
	return model(
		{ desk: "Desk", hub: "Hub", report: "Report", archive: "Archive" },
		[
			edge("submit", "desk", "hub"),
			edge("submit-inferred", "desk", "hub", "inferred"),
			edge("ack", "hub", "desk", "inferred"),
			edge("write", "hub", "report"),
			edge("mirror", "hub", "archive", "inferred"),
			edge("catalog", "archive", "report"),
			edge("import", "desk", "hub", "detected", "dependency"),
		],
		[zone("intake", "Intake", "desk"), zone("work", "Work", "hub"), zone("store", "Store", "archive", "report")],
		[
			flow(receive, "Submit document", "intake", "work", "submit", "submit-inferred"),
			flow(receipt, "Return receipt", "work", "intake", "ack"),
			flow(copy, "Copy document", "work", "store", "write", "mirror"),
			flow(index, "Index copy", "store", "store", "catalog"),
			flow(reviewed, "Reviewed channel", "work", "store"),
			flow(unresolved, "Unresolved channel", "intake", "work", "ack", "import", "missing"),
		],
	);
}

/** View options over every flow record, as the inspector passes for an unfiltered scope. */
function viewOf(records: DfdRecords, options: Omit<TerminalDfdOptions, "flowIds">): TerminalDfdOptions {
	return { ...options, flowIds: new Set(records.dataFlows.map(({ id }) => id)) };
}

const viewports = [
	{ width: 80, height: 24 },
	{ width: 96, height: 30 },
];

describe("terminal DFD projections", () => {
	it.each(viewports)("projects canonical zone and scope views at $width x $height", ({ width, height }) => {
		const { graph, records } = documentModel();
		const options = viewOf(records, { scopeId: root, width, height, selectedId: copy });
		const overview = renderLevel1ZoneDfd(graph, records, options);
		const scope = renderLevel2ScopeDfd(graph, records, options);

		for (const view of [overview, scope]) {
			for (const line of view.lines) expect(line.length).toBeLessThanOrEqual(width);
			expect(view.lines.length).toBeLessThanOrEqual(height);
			expect(view.selectedId).toBe(copy);
			expect(view.overflowSummary).toBeUndefined();
		}
		const overviewText = overview.lines.join("\n");
		expect(overviewText).toMatch(
			/\[Z\d+ Intake\] -> \[Z\d+ Work\] \| 2 flow\(s\) D0 I0 M1 U1; 3 unresolved ref\(s\)/,
		);
		expect(overviewText).toMatch(/\[Z\d+ Work\] -> \[Z\d+ Intake\] \| 1 flow\(s\) D0 I1 M0 U0/);
		expect(overviewText).toMatch(/^> \[Z\d+ Work\] -> \[Z\d+ Store\] \| 2 flow\(s\) D0 I0 M1 U1/m);
		expect(overviewText).toContain("Selected: Copy document");
		expect(overview.selectableIds).toEqual([receive, unresolved, copy, reviewed, receipt, index]);

		const scopeText = scope.lines.join("\n");
		expect(scopeText).toContain("Zone only: Reviewed channel");
		expect(scopeText).toContain("Component link unknown: Unresolved channel");
		expect(scope.lines.filter((line) => line.includes(" -> "))).toHaveLength(5);
		expect(scope.lines.filter((line) => line.startsWith("> "))).toHaveLength(2);
		expect(scope.selectableIds).toEqual([receive, receipt, copy, reviewed, unresolved, index]);
	});

	it.each(viewports)("discloses ranked zone and component overflow at $width x $height", (viewport) => {
		const leaves = Array.from({ length: 11 }, (_, i) => `leaf-${String(i).padStart(2, "0")}`);
		const longLabel = `Hub\r\n\t${"漢".repeat(60)}`;
		const { graph, records } = model(
			{ hub: longLabel, ...Object.fromEntries(leaves.map((id) => [id, id])) },
			leaves.map((id) => edge(id, "hub", id)),
			[zone("hub", longLabel, "hub"), ...leaves.map((id) => zone(id, id, id))],
			leaves.map((id) => flow(`flow:${id}`, id, "hub", id, id)),
		);
		const options = viewOf(records, { scopeId: root, ...viewport });
		const overview = renderLevel1ZoneDfd(graph, records, options);
		const scope = renderLevel2ScopeDfd(graph, records, options);
		for (const view of [overview, scope]) {
			for (const line of view.lines) {
				expect(line).not.toMatch(/[\r\n\t]/);
				// Each fixture ideograph occupies two terminal cells, not one UTF-16 unit.
				expect(line.length + (line.match(/漢/g)?.length ?? 0)).toBeLessThanOrEqual(viewport.width);
			}
			expect(view.lines.some((line) => line.includes("漢"))).toBe(true);
			expect(view.lines).toContain(view.overflowSummary);
			expect(view.selectedId).toBeUndefined();
		}
		expect(overview.overflowSummary).toBe("Hidden: 6 zones, 6 flows, 6 bundles");
		expect(scope.overflowSummary).toBe("Hidden: 2 components, 2 flows, 2 links");
		expect(overview.selectableIds).toEqual(leaves.slice(0, 5).map((id) => `flow:${id}`));
		expect(scope.selectableIds).toEqual(leaves.slice(0, 9).map((id) => `flow:${id}`));

		graph.nodes.reverse();
		graph.edges.reverse();
		records.scopes[0].flowNodeIds.reverse();
		records.trustZones.reverse();
		records.dataFlows.reverse();
		expect(renderLevel1ZoneDfd(graph, records, options)).toEqual(overview);
		expect(renderLevel2ScopeDfd(graph, records, options)).toEqual(scope);
	});

	it.each(viewports)("keeps a late canonical selection visible at $width x $height", (viewport) => {
		const { graph, records } = documentModel();
		const ids = Array.from({ length: 35 }, (_, i) => `flow:document-${String(i).padStart(2, "0")}`);
		records.dataFlows = ids.map((id) => flow(id, id, "intake", "work", "submit"));
		const selectedId = ids.at(-1);
		const options = viewOf(records, { scopeId: root, ...viewport });
		const initial = renderLevel2ScopeDfd(graph, records, options);
		expect(initial.selectableIds).not.toContain(selectedId);
		const selected = renderLevel2ScopeDfd(graph, records, { ...options, selectedId });
		expect(selected.lines).toHaveLength(viewport.height);
		expect(selected.lines.find((line) => line.startsWith("> "))).toContain(selectedId);
		expect(selected.selectedId).toBe(selectedId);
		expect(selected.selectableIds).toEqual(ids.slice(-(viewport.height - 2)));
		expect(selected.lines.at(-1)).toMatch(/^Hidden: .* flows, .* links$/);
	});

	it("pins selected endpoints and preserves Level 1 Selected under overflow", () => {
		// topWithPinned keeps selected endpoints visible past ZONE_LIMIT and COMPONENT_LIMIT,
		// and Level 1 preserves Selected: alongside overflowSummary.
		const leaves = Array.from({ length: 11 }, (_, i) => `leaf-${String(i).padStart(2, "0")}`);
		const { graph, records } = model(
			{ hub: "Hub", ...Object.fromEntries(leaves.map((id) => [id, id])) },
			leaves.map((id) => edge(id, "hub", id)),
			[zone("hub", "Hub", "hub"), ...leaves.map((id) => zone(id, id, id))],
			[
				...leaves.map((id) => flow(`flow:${id}`, id, "hub", id, id)),
				flow("flow:leaf-00-extra", "Bundled extra flow", "hub", "leaf-00", "leaf-00"),
			],
		);
		expect(
			renderLevel1ZoneDfd(graph, records, viewOf(records, { scopeId: root, width: 80, height: 20 })).selectableIds,
		).not.toContain("flow:leaf-10");
		expect(
			renderLevel2ScopeDfd(graph, records, viewOf(records, { scopeId: root, width: 80, height: 20 })).selectableIds,
		).not.toContain("flow:leaf-10");

		const pinnedL1 = renderLevel1ZoneDfd(
			graph,
			records,
			viewOf(records, {
				scopeId: root,
				width: 80,
				height: 10,
				selectedId: "flow:leaf-10",
			}),
		);
		expect(pinnedL1.selectedId).toBe("flow:leaf-10");
		expect(pinnedL1.selectableIds).toContain("flow:leaf-10");
		expect(pinnedL1.lines.some((line) => line.startsWith("> ") && line.includes("leaf-10"))).toBe(true);

		const pinnedL2 = renderLevel2ScopeDfd(
			graph,
			records,
			viewOf(records, {
				scopeId: root,
				width: 80,
				height: 20,
				selectedId: "flow:leaf-10",
			}),
		);
		expect(pinnedL2.selectedId).toBe("flow:leaf-10");
		expect(pinnedL2.selectableIds).toContain("flow:leaf-10");
		expect(pinnedL2.lines.some((line) => line.startsWith("> ") && line.includes("leaf-10"))).toBe(true);

		const bundledL1 = renderLevel1ZoneDfd(
			graph,
			records,
			viewOf(records, {
				scopeId: root,
				width: 80,
				height: 10,
				selectedId: "flow:leaf-00-extra",
			}),
		);
		expect(bundledL1.selectedId).toBe("flow:leaf-00-extra");
		expect(bundledL1.overflowSummary).toBeDefined();
		expect(bundledL1.lines).toContain("Selected: Bundled extra flow");
		expect(bundledL1.lines).toContain(bundledL1.overflowSummary);
		expect(bundledL1.lines.length).toBeLessThanOrEqual(10);
	});

	it("honors authoritative flowIds, handles height = 2 overflow safely, and bounds wide CJK/emoji widths", () => {
		const { graph, records } = documentModel();
		records.scopes.push({
			id: "scope:child",
			parentId: root,
			title: "Isolated child",
			description: "Child without local flows",
			flowNodeIds: [],
			objectiveIds: [],
			evidenceIds: [],
		});
		const authoritative = renderLevel1ZoneDfd(graph, records, {
			scopeId: "scope:child",
			width: 80,
			height: 20,
			flowIds: new Set([copy]),
		});
		expect(authoritative.selectableIds).toEqual([copy]);

		for (const render of [renderLevel1ZoneDfd, renderLevel2ScopeDfd]) {
			const tiny = render(
				graph,
				records,
				viewOf(records, {
					scopeId: root,
					selectedId: copy,
					width: 80,
					height: 2,
				}),
			);
			expect(tiny.lines).toHaveLength(2);
			expect(tiny.overflowSummary).toMatch(/^Hidden:/);
			expect(tiny.lines[1]).toBe(tiny.overflowSummary);
			expect(tiny.lines.join("\n")).not.toMatch(/^No (?:zones|components)/m);
			expect(render(graph, records, viewOf(records, { scopeId: root, width: -5, height: 10 }))).toMatchObject({
				lines: [],
				selectableIds: [],
			});
		}

		const wideModel = model(
			{ a: "境界🔒システム管理", b: "👩‍👩‍👧‍👦データ保存先" },
			[edge("e", "a", "b")],
			[zone("za", "境界🔒ソース", "a"), zone("zb", "👩‍👩‍👧‍👦ターゲット", "b")],
			[flow("flow:wide", "🔐境界データ転送確認ラベル", "za", "zb", "e")],
		);
		for (const render of [renderLevel1ZoneDfd, renderLevel2ScopeDfd]) {
			const view = render(
				wideModel.graph,
				wideModel.records,
				viewOf(wideModel.records, {
					scopeId: root,
					width: 36,
					height: 12,
				}),
			);
			for (const line of view.lines) {
				expect(visibleWidth(line)).toBeLessThanOrEqual(36);
			}
		}
	});

	it("measures CJK, emoji and control-laden labels in terminal cells", () => {
		// Tangut ideographs and Thai SARA AM occupy two cells; text-style symbols such as ⚠ occupy one.
		const wide = model(
			{ a: "境界🔒システム", b: "🇯🇵保存先" },
			[edge("e", "a", "b")],
			[zone("za", "⚠ Alerts", "a"), zone("zb", `${"𘠀".repeat(12)}กำ`, "b")],
			[flow("flow:wide", "\x1b[31m🔐転送\u202e", "za", "zb", "e")],
		);
		const render = (width: number) =>
			[renderLevel1ZoneDfd, renderLevel2ScopeDfd].flatMap(
				(view) => view(wide.graph, wide.records, viewOf(wide.records, { scopeId: root, width, height: 12 })).lines,
			);
		for (let width = 16; width <= 80; width++) {
			for (const line of render(width)) {
				expect(visibleWidth(line)).toBeLessThanOrEqual(width);
				expect(line).not.toMatch(/[\x1b\u202e]/u);
				// A flag is one grapheme of two code points: clipping keeps both or neither.
				expect(line.includes("🇯") ? line.includes("🇯🇵") : true).toBe(true);
			}
		}
		expect(render(64)).toEqual([
			"Level 1: zones | modeled flows (D detected, I inferred, M mix...",
			"  [Z1 ⚠ Alerts] -> [Z2 𘠀𘠀𘠀𘠀...] | 1 flow(s) D1 I0 M0 U0",
			"Level 2: scope | ranked modeled components",
			"  [C1 境界🔒シ...] -> [C2 🇯🇵保存先] | detected: [31m🔐転送",
		]);
	});

	it("keeps zero-width-joined emoji whole while removing bidi and other controls", () => {
		const family = "👩\u200d👩\u200d👧\u200d👦";
		const hostile = `${family}\u202eTeam\u2066\u200e\x1b\x85`;
		expect(hostile.replace(terminalUnsafeChars, " ")).toBe(`${family} Team    `);
		const joined = model(
			{ a: hostile, b: "Store" },
			[edge("e", "a", "b")],
			[zone("za", hostile, "a"), zone("zb", "Store", "b")],
			[flow("flow:family", hostile, "za", "zb", "e")],
		);
		const lines = [renderLevel1ZoneDfd, renderLevel2ScopeDfd].flatMap(
			(view) =>
				view(joined.graph, joined.records, viewOf(joined.records, { scopeId: root, width: 60, height: 12 })).lines,
		);
		for (const line of lines.filter((text) => text.includes("Team"))) {
			expect(line).not.toMatch(/[\u202e\u2066\u200e\x1b\x85]/u);
			const segments = [...graphemes.segment(line)].map(({ segment }) => segment);
			// Every joiner sits inside a whole family grapheme; none was split into separate emoji.
			expect(segments).toContain(family);
			for (const segment of segments.filter((part) => part.includes("\u200d"))) expect(segment).toBe(family);
			expect(visibleWidth(line)).toBeLessThanOrEqual(60);
			expect(line).toContain(`${family} Team`);
		}
		expect(lines.filter((text) => text.includes("Team")).length).toBeGreaterThanOrEqual(2);
	});
});
