import { describe, expect, it } from "vitest";
import { exportThreatModelHtml } from "../../src/threat-model/exporters/html.ts";
import { exportThreatModelMarkdown } from "../../src/threat-model/exporters/markdown.ts";
import type { EvidenceFreshness } from "../../src/threat-model/workspace/staleness.ts";
import { confirmedEditEvidenceSummary } from "../../src/threat-model/workspace/validation.ts";
import type { ThreatModelWorkspace } from "../../src/threat-model/workspace.ts";

const scenario = (id: string, title: string, evidenceIds: string[]) => ({
	id,
	scopeId: "root",
	title,
	concern: `${title} concern`,
	architecturalAssumptions: [],
	objectiveIds: [],
	trustZoneIds: [],
	dataFlowIds: [],
	evidenceIds,
});

const mitigation = (
	id: string,
	scenarioId: string,
	priority: "now" | "next" | "later" | "unranked",
	recommendation: string,
) => ({
	id,
	scenarioId,
	controlObservationIds: [],
	impactAssessmentIds: [],
	recommendation,
	priority,
	rationale: `${recommendation} rationale`,
	evidenceIds: [],
});

function model(): ThreatModelWorkspace {
	return {
		version: 1,
		rootScopeId: "root",
		flowGraph: {
			version: 1,
			analysis: {
				engine: "codeboarding",
				mode: "architecture",
				generatedAt: "2026-11-30T10:00:00Z",
				summary: "Architecture analysis",
				sourcePath: "/home/alice/.pi/analysis.json",
			},
			project: {
				name: "billing",
				root: "/home/alice/work/billing-service",
				scannedAt: "2026-12-01T09:00:00Z",
				gitBranch: "main",
				gitCommit: "0123456789abcdef0123456789abcdef01234567",
				fileCount: 1,
				lineCount: 1,
				durationMs: 1,
				languages: [],
			},
			nodes: [
				{
					id: "api",
					label: "Billing API",
					kind: "process",
					boundary: "project",
					description: "",
					files: [],
					technologies: [],
				},
			],
			edges: [],
			files: [],
			warnings: ["Model coverage is partial."],
		},
		records: {
			objectives: [],
			scopes: [
				{
					id: "root",
					title: "Billing",
					description: "Billing service",
					objectiveIds: [],
					flowNodeIds: ["api"],
					evidenceIds: [],
				},
			],
			trustZones: [],
			dataFlows: [],
			scenarios: [
				scenario("s-accepted", "Accepted scenario", ["fresh-src"]),
				scenario("s-contested", "Contested scenario", ["fresh-src"]),
				scenario("s-draft", "Draft scenario", ["fresh-src"]),
				scenario("s-edited", "Edited scenario", ["fresh-src", "edit-audit"]),
				scenario("s-stale", "Stale scenario", ["stale-src"]),
				scenario("s-rejected", "Rejected scenario", ["fresh-src"]),
				scenario("s-deferred", "Deferred scenario", ["fresh-src"]),
			],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [
				mitigation("m-later", "s-draft", "later", "Later mitigation"),
				mitigation("m-now", "s-accepted", "now", "Rotate signing keys"),
				mitigation("m-unranked", "s-draft", "unranked", "Unranked mitigation"),
				mitigation("m-next", "s-stale", "next", "Pin the webhook origin"),
			],
			evidence: [
				{
					id: "fresh-src",
					summary: "Checked handler",
					provenance: { kind: "source", file: "src/api.ts", line: 1, sha256: "a".repeat(64) },
				},
				{
					id: "stale-src",
					summary: "Changed handler",
					provenance: { kind: "source", file: "src/hook.ts", line: 4, sha256: "b".repeat(64) },
				},
				{
					id: "edit-audit",
					summary: confirmedEditEvidenceSummary,
					provenance: { kind: "stakeholder", attributedTo: "Pi reviewer" },
				},
			],
			contests: [
				{
					id: "c1",
					scopeId: "root",
					target: { kind: "scenario", id: "s-contested" },
					raisedBy: "Reviewer",
					raisedAt: "2026-12-02",
					concern: "Not reachable",
					evidenceIds: [],
				},
			],
			decisions: [
				decision("d1", "s-accepted", "accept"),
				decision("d2", "s-rejected", "reject"),
				decision("d3", "s-deferred", "defer"),
				{ ...decision("d4", "s-edited", "revise"), evidenceIds: ["edit-audit"] },
				// A later accept supersedes an earlier reject on the same record.
				decision("d0", "s-accepted", "reject", "2026-12-01"),
			],
		},
		completions: [
			{ scopeId: "root", stage: "S1", completedAt: "2026-12-01T10:00:00Z" },
			{
				scopeId: "root",
				stage: "S1",
				completedAt: "2026-12-03T10:00:00Z",
				models: [
					{ provider: "anthropic", id: "draft-model" },
					{ provider: "openai", id: "fallback-model" },
				],
				piVersion: "1.2.3",
			},
			// A receipt recorded before provenance was.
			{ scopeId: "root", stage: "S3", completedAt: "2026-12-02T10:00:00Z" },
			// The host assembles S7; no model serves it.
			{ scopeId: "root", stage: "S7", completedAt: "2026-12-04T10:00:00Z", piVersion: "1.2.3" },
		],
	};
}

function decision(
	id: string,
	scenarioId: string,
	outcome: "accept" | "reject" | "defer" | "revise",
	at = "2026-12-03",
) {
	return {
		id,
		scopeId: "root",
		target: { kind: "scenario" as const, id: scenarioId },
		decidedBy: "Pi reviewer",
		decidedAt: at,
		outcome,
		rationale: `${outcome} rationale`,
		evidenceIds: [],
	};
}

const checked: EvidenceFreshness[] = [
	{ evidenceId: "fresh-src", status: "fresh", reason: "matching-hash" },
	{ evidenceId: "stale-src", status: "stale", reason: "source-hash-changed" },
	{ evidenceId: "edit-audit", status: "attributed" },
];

function section(output: string, heading: string): string {
	const start = output.indexOf(heading);
	expect(start).toBeGreaterThanOrEqual(0);
	const end = output.indexOf("\n#", start + heading.length);
	return output.slice(start, end < 0 ? undefined : end);
}

function entry(output: string, title: string): string {
	return section(output, `#### ${title}`);
}

describe("export provenance", () => {
	it("prints recorded git, scan, analysis, scope and stage facts without the local home path", () => {
		const output = exportThreatModelMarkdown(model(), { evidenceFreshness: checked });
		const provenance = section(output, "## Provenance");
		expect(provenance).toContain("**Project directory:** billing&#45;service");
		expect(provenance).toContain("**Git branch:** main");
		expect(provenance).toContain("**Git commit:** 0123456789abcdef0123456789abcdef01234567");
		expect(provenance).toContain("**Source scan:** 2026&#45;12&#45;01T09&#58;00&#58;00Z");
		expect(provenance).toContain("codeboarding, architecture mode, generated 2026&#45;11&#45;30T10&#58;00&#58;00Z");
		expect(provenance).toContain("**Scope:** Billing&#58; 1 scope, 1 graph component, 0 modeled data flows");
		expect(provenance).toContain("**Components in scope:** Billing API");
		// Latest receipt per stage, in stage order, with the models that served it and the recording Pi version.
		expect(provenance).toContain(
			"**Stage completions:** S1 completed 2026&#45;12&#45;03T10&#58;00&#58;00Z by anthropic/draft&#45;model and openai/fallback&#45;model &#40;pi 1.2.3&#41;, S3 completed 2026&#45;12&#45;02T10&#58;00&#58;00Z, S7 completed 2026&#45;12&#45;04T10&#58;00&#58;00Z &#40;pi 1.2.3&#41;",
		);
		expect(provenance).toContain("**Analysis warnings:** Model coverage is partial.");
		expect(provenance).toContain("1 attributed, 1 fresh, 1 stale");
		// Only the receipt that predates provenance is named.
		expect(provenance).toContain("**Not recorded in the workspace:** Pi version for S3, model and provider for S3");
		const html = exportThreatModelHtml(model());
		expect(html).toContain(
			"S1 completed 2026-12-03T10:00:00Z by anthropic/draft-model and openai/fallback-model (pi 1.2.3)",
		);
		expect(html).toContain(
			"<dt>Not recorded in the workspace</dt><dd>Pi version for S3, model and provider for S3</dd>",
		);
		for (const text of [exportThreatModelMarkdown(model()), exportThreatModelHtml(model())]) {
			expect(text).not.toContain("/home/alice");
			expect(text).not.toContain("alice");
		}
	});

	it("omits facts the workspace does not record", () => {
		const workspace = model();
		delete workspace.flowGraph.analysis;
		delete workspace.flowGraph.project.gitCommit;
		workspace.flowGraph.project.gitBranch = "";
		workspace.flowGraph.project.scannedAt = "";
		workspace.completions = [];
		const provenance = section(exportThreatModelMarkdown(workspace), "## Provenance");
		for (const label of ["Git branch", "Git commit", "Source scan", "Flow analysis", "Stage completions"]) {
			expect(provenance).not.toContain(`**${label}:**`);
		}
		expect(provenance).toContain("Not checked for this export; no evidence is presented as current");
		expect(provenance).not.toContain("**Not recorded in the workspace:**");
	});

	it("drops the not-recorded line when every receipt records its provenance", () => {
		const workspace = model();
		workspace.completions = workspace.completions.map((completion) => ({
			...completion,
			piVersion: "1.2.3",
			...(completion.stage !== "S7" && { models: [{ provider: "faux", id: "draft-model" }] }),
		}));
		const markdown = section(exportThreatModelMarkdown(workspace), "## Provenance");
		expect(markdown).toContain(
			"S3 completed 2026&#45;12&#45;02T10&#58;00&#58;00Z by faux/draft&#45;model &#40;pi 1.2.3&#41;",
		);
		expect(markdown).not.toContain("Not recorded in the workspace");
		expect(exportThreatModelHtml(workspace)).not.toContain("Not recorded in the workspace");
	});

	it("states the AI-drafted review status line in both formats", () => {
		const line =
			"AI-drafted; review status: 5 of 15 records reviewed (9 draft (not reviewed), 1 contested (open contest), 1 accepted, 1 rejected, 1 deferred, 1 edited by reviewer, 1 supplied by reviewer).";
		const markdown = exportThreatModelMarkdown(model());
		expect(markdown.split("\n")[2]).toBe(`**${line}**`);
		expect(exportThreatModelHtml(model())).toContain(`<p class="review-line">${line.replaceAll("'", "&#39;")}</p>`);
	});
});

describe("per-record review and freshness status", () => {
	it("marks every record with its review outcome and evidence freshness", () => {
		const output = exportThreatModelMarkdown(model(), { evidenceFreshness: checked });
		expect(entry(output, "Accepted scenario")).toContain("**Review:** Accepted");
		expect(entry(output, "Accepted scenario")).toContain("**Freshness:** Fresh");
		expect(entry(output, "Contested scenario — CONTESTED")).toContain("**Review:** Contested &#40;open contest&#41;");
		expect(entry(output, "Draft scenario")).toContain("**Review:** Draft &#40;not reviewed&#41;");
		expect(entry(output, "Edited scenario")).toContain("**Review:** Edited by reviewer");
		expect(entry(output, "Rejected scenario")).toContain("**Review:** Rejected");
		expect(entry(output, "Deferred scenario")).toContain("**Review:** Deferred");
		const stale = entry(output, "Stale scenario — STALE");
		expect(stale).toContain("**Freshness:** STALE&#58; cites stale or unavailable evidence&#58; stale&#45;src");
		// A mitigation's rank rests on its scenario's evidence.
		expect(entry(output, "Pin the webhook origin — STALE")).toContain("**Freshness:** STALE");
		const staleEvidence = entry(output, "stale&#45;src — STALE");
		expect(staleEvidence).toContain("STALE&#58; changed since it was cited &#40;source hash changed&#41;");
		expect(staleEvidence).toContain("**Review:** Draft");
		expect(entry(output, "edit&#45;audit — UNVERIFIED")).toContain("**Review:** Supplied by reviewer");
		expect(entry(output, "fresh&#45;src")).toContain("**Freshness:** Fresh&#58; matched the source");
	});

	it("never presents unchecked evidence as fresh", () => {
		for (const output of [exportThreatModelMarkdown(model()), exportThreatModelHtml(model())]) {
			expect(output).not.toMatch(/Freshness:\*\* Fresh|<dd>Fresh/);
		}
		const markdown = exportThreatModelMarkdown(model());
		expect(entry(markdown, "fresh&#45;src — UNVERIFIED")).toContain(
			"Unverified&#58; freshness was not checked for this export",
		);
		expect(entry(markdown, "Accepted scenario")).toContain(
			"Unverified&#58; cites unchecked evidence&#58; fresh&#45;src",
		);
		// Attribution is never promoted to fresh, even when a report says so.
		const promoted = exportThreatModelMarkdown(model(), {
			evidenceFreshness: [{ evidenceId: "edit-audit", status: "fresh", reason: "matching-hash" }],
		});
		expect(entry(promoted, "edit&#45;audit — UNVERIFIED")).toContain("attributed statement");
	});

	it("flags stale and unverified evidence with visible HTML badges", () => {
		const output = exportThreatModelHtml(model(), { evidenceFreshness: checked });
		expect(output).toContain('<h4>stale-src<span class="badge badge-stale">STALE</span></h4>');
		expect(output).toContain('<h4>edit-audit<span class="badge badge-unverified">UNVERIFIED</span></h4>');
		expect(output).toContain('<h4>Contested scenario<span class="badge badge-contested">CONTESTED</span></h4>');
		expect(output).toContain("<dt>Freshness</dt><dd>Fresh: matched the source or graph at the last check</dd>");
	});
});

describe("review summary ordering", () => {
	it("puts ranked mitigations before the scope sections, highest priority first", () => {
		const output = exportThreatModelMarkdown(model(), { evidenceFreshness: checked });
		const ranked = section(output, "### Ranked mitigations");
		expect(output.indexOf("### Ranked mitigations")).toBeLessThan(output.indexOf("## Scopes"));
		const order = ["Rotate signing keys", "Pin the webhook origin", "Later mitigation", "Unranked mitigation"];
		const positions = order.map((title) => ranked.indexOf(title));
		expect(positions.every((position) => position > 0)).toBe(true);
		expect(positions).toEqual(positions.toSorted((a, b) => a - b));
		expect(ranked).toContain("| now | [Rotate signing keys](#record-");
		expect(ranked).toMatch(
			/\| next \| \[Pin the webhook origin\]\(#record-\d+\) \| \[Stale scenario\]\(#record-\d+\) \| Draft/,
		);
	});

	it("lists stale records first, then contested, then unreviewed, with working anchors", () => {
		const output = exportThreatModelMarkdown(model(), { evidenceFreshness: checked });
		const table = section(output, "### Needs review");
		const rows = table.split("\n").filter((line) => line.startsWith("| ["));
		expect(rows[0]).toContain("Stale scenario");
		expect(rows.slice(0, 3).join("\n")).toContain("stale&#45;src");
		const contested = rows.findIndex((row) => row.includes("Contested scenario"));
		const draft = rows.findIndex((row) => row.includes("Draft scenario"));
		expect(contested).toBeGreaterThan(0);
		expect(draft).toBeGreaterThan(contested);
		expect(rows.some((row) => row.includes("Accepted scenario"))).toBe(false);
		for (const [, anchor] of table.matchAll(/\]\(#([a-z0-9-]+)\)/g)) {
			expect(output).toContain(`<a id="${anchor}"></a>`);
		}
		const counts = section(output, "## Review summary");
		expect(counts).toContain("| Threat scenario | 7 | 4 | 1 | 2 | 1 | 0 |");
	});
});

describe("export escaping", () => {
	const hostile = `</pre><script>alert(1)</script>"]-->|x| n0 %%{init: {"theme":"dark"}}%%`;

	it("keeps a hostile component name inert in the HTML Mermaid block and the rest of the page", () => {
		const workspace = model();
		workspace.flowGraph.nodes[0].label = hostile;
		workspace.flowGraph.project.name = hostile;
		workspace.records.scopes[0].title = hostile;
		workspace.records.mitigationPriorities[0].recommendation = hostile;
		const output = exportThreatModelHtml(workspace, { evidenceFreshness: checked });
		expect(output).not.toMatch(/<script\b|<\/script|\bsrc\s*=|\bon[a-z]+\s*=/i);
		expect(output.match(/<pre\b/g)?.length).toBe(output.match(/<\/pre>/g)?.length);
		const blocks = [...output.matchAll(/<pre class="mermaid">([\s\S]*?)<\/pre>/g)].map((match) => match[1]);
		expect(blocks.length).toBeGreaterThan(0);
		for (const block of blocks) {
			expect(block).not.toMatch(/[<>]/);
			// Entity-decoded, each node line is one quoted label: the name cannot close it or add directives.
			const source = block.replaceAll("&#34;", '"').replaceAll("&#38;", "&").replaceAll("&#39;", "'");
			expect(source).not.toContain("%%{");
			for (const line of source.split("\n").filter((text) => /^\s+n\d+\[/.test(text))) {
				expect(line).toMatch(/^\s+n\d+\["[^"]*"\]$/);
			}
		}
		expect([...output.matchAll(/\bhref="([^"]+)"/g)].every(([, href]) => href.startsWith("#"))).toBe(true);
	});

	it("keeps Markdown tables, links and raw HTML inert when record text contains them", () => {
		const workspace = model();
		const title = "Evil | cell\n| injected | row |\n[click](https://evil.test) <img src=x onerror=alert(1)> `code`";
		workspace.records.mitigationPriorities[1].recommendation = title;
		workspace.records.scenarios[1].title = title;
		workspace.records.evidence[1].id = "ev|<b>";
		workspace.records.scenarios[4].evidenceIds = ["ev|<b>"];
		const output = exportThreatModelMarkdown(workspace, { evidenceFreshness: checked });
		expect(output).not.toMatch(/<img|<b>|\]\(https?:|https:\/\//);
		for (const heading of ["## Review summary", "### Ranked mitigations", "### Needs review"]) {
			const lines = section(output, heading)
				.split("\n")
				.filter((line) => line.startsWith("|"));
			expect(lines.length).toBeGreaterThan(2);
			const columns = lines[0].split("|").length;
			for (const line of lines) expect(line.split("|").length).toBe(columns);
		}
		expect(output).toContain(
			"Evil &#124; cell &#124; injected &#124; row &#124; &#91;click&#93;&#40;https&#58;//evil.test&#41;",
		);
	});
});
