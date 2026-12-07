import type { ThreatModelWorkspace } from "../workspace.ts";
import {
	buildThreatModelReport,
	FRESHNESS_LABELS,
	KIND_LABELS,
	REPORT_NOTE,
	REVIEW_LABELS,
	type ReportEntry,
	type ReportRow,
	type ReportStatus,
	type ReportValue,
	type ThreatModelExportOptions,
	type ThreatModelReport,
} from "./report.ts";

export type { ThreatModelExportOptions } from "./report.ts";

/** Render a validated architectural workspace as Markdown with local navigation and Mermaid diagrams. */
export function exportThreatModelMarkdown(workspace: ThreatModelWorkspace, options?: ThreatModelExportOptions): string {
	const report = buildThreatModelReport(workspace, options);
	const lines = [
		`# Architectural threat model: ${markdownLabel(report.project)}`,
		"",
		// Authored text and counts only; no record content.
		`**${report.reviewLine}**`,
		"",
		REPORT_NOTE,
		"",
		...markdownFacts(report.facts),
		"",
		"## Provenance",
		"",
		...markdownFacts(report.provenance),
		"",
		...markdownSummary(report.summary),
		"## Scopes",
		"",
		...report.scopes.map((scope) => `${"    ".repeat(scope.depth)}- ${markdownLink(scope.title, scope.anchor)}`),
		`- ${markdownLink("Evidence register", "evidence")}`,
		"",
	];
	for (const scope of report.scopes) {
		lines.push(
			`<a id="${scope.anchor}"></a>`,
			"",
			`## ${markdownLabel(scope.title)}${scope.status.freshness.status === "stale" ? " — STALE" : ""}`,
			"",
			markdownText(scope.description),
			"",
		);
		lines.push(
			...markdownFacts([
				...statusFacts(scope.status),
				["Scope ID", [{ text: scope.id }]],
				["Parent", scope.parent ? [scope.parent] : []],
				["Evidence", scope.evidence],
			]),
		);
		lines.push("", "### Data flow diagrams", "");
		for (const [i, diagram] of scope.diagrams.entries()) {
			lines.push(
				`**View ${i + 1} of ${scope.diagrams.length}**`,
				"",
				"```mermaid",
				diagram.source.trimEnd(),
				"```",
				"",
			);
		}
		for (const { title, entries } of scope.groups) {
			lines.push(`### ${markdownLabel(title)}`, "", ...entries.flatMap(markdownEntry));
		}
	}
	lines.push('<a id="evidence"></a>', "", "## Evidence register", "", ...report.evidence.flatMap(markdownEntry));
	if (!report.evidence.length) lines.push("No evidence was recorded.", "");
	return lines.join("\n");
}

function markdownSummary({ kinds, mitigations, attention }: ThreatModelReport["summary"]): string[] {
	const lines = ["## Review summary", ""];
	lines.push(
		...markdownTable(
			["Record kind", "Records", "Reviewed", "Contested", "Draft", "Stale", "Unverified"],
			kinds.map((row) => [
				markdownText(KIND_LABELS[row.kind]),
				...[row.total, row.reviewed, row.contested, row.draft, row.stale, row.unverified].map(String),
			]),
		),
		"",
		"### Ranked mitigations",
		"",
	);
	if (mitigations.length) {
		lines.push(
			...markdownTable(
				["Priority", "Mitigation", "Scenario", "Review", "Freshness"],
				mitigations.map((row) => [
					markdownText(row.priority ?? "unranked"),
					rowLink(row),
					row.scenario ? valueText(row.scenario) : "",
					markdownText(REVIEW_LABELS[row.status.review]),
					markdownText(FRESHNESS_LABELS[row.status.freshness.status]),
				]),
			),
		);
	} else {
		lines.push("No mitigations were recorded.");
	}
	lines.push("", "### Needs review", "");
	if (attention.length) {
		lines.push(
			"Stale, contested, unreviewed and unverified records, most urgent first.",
			"",
			...markdownTable(
				["Record", "Kind", "Review", "Freshness"],
				attention.map((row) => [
					rowLink(row),
					markdownText(KIND_LABELS[row.kind]),
					markdownText(REVIEW_LABELS[row.status.review]),
					markdownText(freshnessText(row.status)),
				]),
			),
		);
	} else {
		lines.push("Every record has a reviewer decision and fresh evidence.");
	}
	lines.push("");
	return lines;
}

function markdownTable(headers: string[], rows: string[][]): string[] {
	// Cell text is escaped by markdownText, so a pipe or newline in a record cannot add columns or rows.
	return [
		`| ${headers.join(" | ")} |`,
		`| ${headers.map(() => "---").join(" | ")} |`,
		...rows.map((cells) => `| ${cells.join(" | ")} |`),
	];
}

function rowLink(row: ReportRow): string {
	return valueText({ text: row.title, anchor: row.anchor });
}

function freshnessText({ freshness }: ReportStatus): string {
	return `${FRESHNESS_LABELS[freshness.status]}: ${freshness.detail}`;
}

function statusFacts(status: ReportStatus): ReportEntry["facts"] {
	return [
		["Review", [{ text: REVIEW_LABELS[status.review] }]],
		["Freshness", [{ text: freshnessText(status) }]],
	];
}

function markdownEntry(entry: ReportEntry): string[] {
	return [
		...(entry.anchor ? [`<a id="${entry.anchor}"></a>`, ""] : []),
		`#### ${markdownLabel(entry.title)}${entry.flag ? ` — ${entry.flag}` : ""}`,
		"",
		...(entry.description ? [markdownText(entry.description), ""] : []),
		...markdownFacts([...(entry.status ? statusFacts(entry.status) : []), ...entry.facts]),
		"",
	];
}

function markdownFacts(facts: ReportEntry["facts"]): string[] {
	return facts
		.filter(([, items]) => items.length > 0)
		.map(([label, items]) => `- **${label}:** ${items.map(valueText).join(", ")}`);
}

function valueText({ text, anchor }: ReportValue): string {
	return anchor ? markdownLink(text, anchor) : markdownText(text);
}

function markdownLink(text: string, anchor: string): string {
	return `[${markdownLabel(text)}](#${anchor})`;
}

function markdownLabel(text: string): string {
	return markdownText(text) || "Unnamed";
}

function markdownText(text: string): string {
	// Disable Markdown syntax, raw HTML, directives, ordered-list prefixes, control chars, and URL/email autolinks.
	return text
		.replace(/\s+/gu, " ")
		.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, "")
		.replace(/\s+/gu, " ")
		.trim()
		.replace(/www\.|[&<>[\]()`~*_\\#!|{}$:=+@-]/gi, (match) =>
			match.length > 1 ? `${match.slice(0, -1)}&#46;` : `&#${match.charCodeAt(0)};`,
		)
		.replace(/^(\d+)\.(?=\s|$)/, "$1&#46;");
}
