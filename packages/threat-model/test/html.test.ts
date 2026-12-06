import { describe, expect, it } from "vitest";
import { exportThreatModelHtml } from "../src/exporters/html.ts";
import type { ThreatModelWorkspace } from "../src/workspace.ts";

function model(): ThreatModelWorkspace {
	return {
		version: 1,
		rootScopeId: "root",
		flowGraph: {
			version: 1,
			project: {
				name: "Plan & Review <draft>",
				root: "/fixture",
				scannedAt: "",
				gitBranch: "",
				fileCount: 0,
				lineCount: 0,
				durationMs: 0,
				languages: [],
			},
			nodes: [],
			edges: [],
			files: [],
			warnings: [],
		},
		records: {
			objectives: [],
			scopes: [
				{
					id: "root",
					title: "Planning view",
					description: "Root workspace",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: 'team" <B>',
					parentId: "root",
					title: "Team <B>",
					description: "Owner's <review> & notes",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: ["ref"],
				},
			],
			trustZones: [
				{
					id: "team",
					scopeId: 'team" <B>',
					title: "Planning",
					trustAssumptions: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: "shared",
					scopeId: "root",
					title: "Shared reports",
					trustAssumptions: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
			],
			dataFlows: [
				{
					id: "exchange",
					scopeId: 'team" <B>',
					title: "Summaries & trends",
					sourceZoneId: "team",
					targetZoneId: "shared",
					dataCategories: ["Counts"],
					flowEdgeIds: [],
					evidenceIds: ["ref"],
				},
			],
			scenarios: [],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			evidence: [
				{
					id: "ref",
					summary: "Planning notes",
					provenance: { kind: "documentation", reference: "https://example.test/notes?part=review&section=plan" },
				},
			],
			contests: [],
			decisions: [],
		},
		snapshots: [],
	};
}

describe("exportThreatModelHtml", () => {
	it("renders a self-contained offline diagram, original Mermaid, and local-only nested navigation", () => {
		const output = exportThreatModelHtml(model());
		expect(output).toMatch(/^<!doctype html>/);
		expect(output).toContain(
			'<li><a href="#scope-1">Planning view</a>\n<ul>\n<li><a href="#scope-2">Team &#60;B&#62;</a>',
		);
		expect(output).toContain('id="scope-2"');
		expect(output).toContain('<a href="#evidence-1">ref</a>');
		expect(output).toContain('id="evidence-1"');
		expect(output).toContain(
			'<span class="zone">Planning</span><span aria-hidden="true">→</span><span class="sr-only"> to </span><span class="zone">Shared reports</span>',
		);
		expect(output).toContain("Mermaid source</summary>");
		expect(output).toContain("Trust crossing: Planning to Shared reports");
		expect(output).toContain("default-src 'none'");
		expect(output).not.toMatch(/<script\b|\bsrc="/);
		expect([...output.matchAll(/\bhref="([^"]+)"/g)].every(([, href]) => href.startsWith("#"))).toBe(true);
	});

	it("renders a bounded script-free SVG with escaped labels and a complete flow list", () => {
		const workspace = model();
		const { records } = workspace;
		records.trustZones[0].title = 'Team <review> & "Notes"';
		const [flow] = records.dataFlows;
		records.dataFlows = Array.from({ length: 13 }, (_, i) => ({
			...flow,
			id: `flow-${String(i + 1).padStart(2, "0")}`,
			title: i === 0 ? "Send <draft> & summary" : i === 12 ? "Final listed flow" : `Flow ${i + 1}`,
			...(i === 1 && { sourceZoneId: flow.targetZoneId, targetZoneId: flow.sourceZoneId }),
		}));
		workspace.snapshots.push({
			id: "captured",
			scopeId: flow.scopeId,
			stage: "S2",
			revision: 1,
			capturedAt: "2026-01-01",
			records: structuredClone(records),
		});
		records.dataFlows[0].title = "Live-only flow label";

		const output = exportThreatModelHtml(workspace, { snapshotId: "captured" });
		const board = output.match(/<svg\b[^>]*>[\s\S]*?<\/svg>/)?.[0] ?? "";
		const flowList = output.match(/<ul class="flow-list" role="list">[\s\S]*?<\/ul>/)?.[0] ?? "";
		const zone = "Team &#60;review&#62; &#38; &#34;Notes&#34;";
		expect(board).toContain("Send &#60;draft&#62; &#38; summary");
		expect(
			board
				.match(/<g\b[^>]*>[\s\S]*?<\/g>/g)
				?.slice(0, 2)
				.map((row) => {
					return [...row.matchAll(/<text[^>]*>([^<]*)<\/text>/g)].slice(1).map((match) => match[1]);
				}),
		).toEqual([
			[zone, "Shared reports"],
			["Shared reports", zone],
		]);
		expect(board.match(/class="board-arrow"/g)).toHaveLength(12);
		expect(board).toContain("Showing first 12 of 13 modeled flows");
		expect(board).not.toContain("Final listed flow");
		expect(flowList.match(/<li class="flow">/g)).toHaveLength(13);
		expect(flowList).toContain("Final listed flow");
		expect(output).toContain('class="board-zoom" type="checkbox"');
		expect(output).toContain('class="board-window" tabindex="0"');
		expect(output).not.toMatch(/<script\b|<review>|<draft>|\bsrc\s*=|\bon[a-z]+\s*=/i);
		const urls = [...output.matchAll(/url\s*\(([^)]*)\)/gi)].map((match) => match[1].trim());
		expect(urls.length).toBeGreaterThan(0);
		expect(urls.every((target) => /^#[a-z0-9_-]+$/i.test(target))).toBe(true);
		expect(output).not.toContain("Live-only flow label");
	});

	it("keeps source references without leaking graph snippets into HTML or Mermaid", () => {
		const workspace = model();
		const reference = { file: "notes.txt", line: 2, text: "GRAPH_SNIPPET_MUST_NOT_APPEAR" };
		workspace.flowGraph.nodes.push({
			id: "notes",
			label: "Notes editor",
			kind: "process",
			boundary: "project",
			description: "Edit notes",
			files: [reference.file],
			technologies: [],
			references: [reference],
		});
		workspace.records.scopes[1].flowNodeIds.push("notes");
		workspace.records.evidence.push({
			id: "note-source",
			summary: "Notes reference",
			provenance: { kind: "source", file: reference.file, line: reference.line },
		});

		const output = exportThreatModelHtml(workspace);
		expect(output).toContain("Notes editor");
		expect(output).toContain("notes.txt:2");
		expect(output).toContain("Mermaid source</summary>");
		expect(output).not.toContain(reference.text);
		expect(output).not.toContain(workspace.flowGraph.project.root);
	});

	it("renders modeled text as literal data without promoting provenance references to links", () => {
		const output = exportThreatModelHtml(model());
		expect(output).toContain("Plan &#38; Review &#60;draft&#62;");
		expect(output).toContain("Owner&#39;s &#60;review&#62; &#38; notes");
		expect(output).toContain("https://example.test/notes?part=review&#38;section=plan");
		expect(output).not.toContain("<review>");
		expect(output).not.toContain('href="https://');
	});

	it("truncates wide CJK/emoji graphemes safely, disambiguates duplicate board labels, and emits local clipPaths", () => {
		const workspace = model();
		const { records } = workspace;
		records.scopes.push({
			id: "team-dup",
			parentId: "root",
			title: "Team <B>",
			description: "Second team with duplicate title",
			objectiveIds: [],
			flowNodeIds: [],
			evidenceIds: [],
		});
		records.trustZones[0].title = "境界データ保護確認用テスト名です";
		records.trustZones[1].title = "😀".repeat(15);
		records.dataFlows.push({
			id: "dup-exchange",
			scopeId: "team-dup",
			title: "Duplicate\u200d scope\u202e flow",
			sourceZoneId: "team",
			targetZoneId: "shared",
			dataCategories: ["Counts"],
			flowEdgeIds: [],
			evidenceIds: [],
		});

		const output = exportThreatModelHtml(workspace);
		expect(output).toContain("境界データ保護確認用テ…");
		expect(output).toContain(`${"😀".repeat(11)}…`);
		expect(output).toContain("Duplicate scope flow");
		expect(output).not.toMatch(/[\u200d\u202e]/);
		const boardLabels = [...output.matchAll(/class="board-window"[^>]*aria-label="([^"]+)"/g)].map(
			(match) => match[1],
		);
		expect(boardLabels).toHaveLength(3);
		expect(new Set(boardLabels).size).toBe(3);
		expect(boardLabels).toContain("Scrollable trust-zone diagram: Team &#60;B&#62; (team-dup), view 1 of 1");
		const clipIds = new Set([...output.matchAll(/<clipPath id="([^"]+)">/g)].map((match) => match[1]));
		expect(clipIds.size).toBe(9);
		const clipRefs = [...output.matchAll(/clip-path="url\(#([^)]+)\)"/g)].map((match) => match[1]);
		expect(clipRefs.length).toBeGreaterThan(0);
		expect(clipRefs.every((id) => clipIds.has(id))).toBe(true);
		const allUrls = [...output.matchAll(/url\s*\(([^)]*)\)/gi)].map((match) => match[1].trim());
		expect(allUrls.every((target) => target.startsWith("#") && clipIds.has(target.slice(1)))).toBe(true);
	});
});
