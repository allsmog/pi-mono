import type { ThreatModelWorkspace } from "../workspace.ts";
import {
	buildThreatModelReport,
	FRESHNESS_LABELS,
	KIND_LABELS,
	REPORT_NOTE,
	REVIEW_LABELS,
	type ReportEntry,
	type ReportRow,
	type ReportScope,
	type ReportStatus,
	type ThreatModelExportOptions,
	type ThreatModelReport,
} from "./report.ts";

type Diagram = ReportScope["diagrams"][number];

const MAX_BOARD_FLOWS = 12;
const GRAPHEMES = new Intl.Segmenter(undefined, { granularity: "grapheme" });
const WIDE_GRAPHEME =
	/[\p{Extended_Pictographic}\u{1100}-\u{115F}\u{2329}\u{232A}\u{2E80}-\u{303E}\u{3040}-\u{A4CF}\u{AC00}-\u{D7A3}\u{F900}-\u{FAFF}\u{FE10}-\u{FE19}\u{FE30}-\u{FE6F}\u{FF01}-\u{FF60}\u{FFE0}-\u{FFE6}\u{1F1E6}-\u{1F1FF}\u{20000}-\u{3FFFD}]/u;

// All styles are authored here; nothing from the workspace is placed in CSS or script.
const STYLES = `
:root{color-scheme:light dark;--ink:#172333;--muted:#425369;--bg:#eef2f6;--surface:#fff;--line:#b8c5d1;--accent:#174887;--tint:#eaf2fc}
@media(prefers-color-scheme:dark){:root{--ink:#e5edf8;--muted:#b9c9db;--bg:#111923;--surface:#1b2736;--line:#52677f;--accent:#9dc9ff;--tint:#243750}}
*{box-sizing:border-box}body{margin:0;color:var(--ink);background:var(--bg);font:1rem/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:76rem;margin:auto;padding:2rem clamp(1rem,4vw,3rem)}a{color:var(--accent);text-underline-offset:.15em}
a:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:3px}:target{outline:2px solid var(--accent);outline-offset:3px;scroll-margin:1rem}
h1,h2,h3,h4{line-height:1.2;margin:0 0 .65rem}h1{font-size:clamp(1.8rem,5vw,3rem)}h2{font-size:1.65rem}h3{font-size:1.2rem}h4{font-size:1rem}p{margin:.5rem 0}
.eyebrow{display:block;margin-bottom:.4rem;color:var(--accent);font-size:.85rem;font-weight:700;text-transform:uppercase;letter-spacing:.08em}
.notice,.muted{color:var(--muted)}.notice{padding:.65rem .9rem;border-inline-start:3px solid var(--accent);background:var(--tint)}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap;border:0}
.card,nav{margin:1.25rem 0;padding:clamp(.8rem,3vw,1.4rem);border:1px solid var(--line);border-radius:.65rem;background:var(--surface)}
nav ul{padding-inline-start:1.25rem;margin:.25rem 0}nav li{padding:.13rem 0}.group{margin-top:1.35rem}.entry{border-top:1px solid var(--line);padding:.7rem 0}.entry:last-child{padding-bottom:0}
dl{margin:.6rem 0}dt{color:var(--muted);font-weight:650}dd{margin:0 0 .35rem}.prose{white-space:pre-wrap}
figure{margin:.7rem 0;padding:.8rem;border:1px solid var(--line);border-radius:.45rem}figcaption{font-weight:700}
.flow-list{list-style:none;padding:0;display:grid;gap:.55rem}.flow{padding:.6rem;background:var(--tint);border-radius:.3rem}
.zones{display:flex;flex-wrap:wrap;align-items:baseline;gap:.45rem;margin:.2rem 0}.zone,.component{padding:.15rem .45rem;border:1px solid var(--line);border-radius:.3rem;background:var(--surface)}
.components{list-style:none;padding:0;display:flex;flex-wrap:wrap;gap:.4rem}summary{cursor:pointer;color:var(--accent)}
.flow-board{margin:.65rem 0}.board-zoom{accent-color:var(--accent)}.board-zoom+label{margin-inline:.2rem .5rem}
.board-help{font-size:.9rem}.board-window{max-block-size:32rem;overflow:auto;border:1px solid var(--line);border-radius:.3rem;background:var(--bg)}
.board-window:focus-visible,.board-zoom:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.board-svg{display:block;width:51.25rem;height:auto}.board-zoom:checked~.board-window .board-svg{width:76.875rem}
.board-svg text{fill:var(--ink);font:14px ui-monospace,monospace;text-anchor:middle}.board-svg .board-heading{fill:var(--muted);font-weight:700}
.board-zone{fill:var(--surface);stroke:var(--line)}.board-svg .board-arrow{fill:var(--accent)}
.summary-table{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.95rem}.summary-table th,.summary-table td{border:1px solid var(--line);padding:.3rem .5rem;text-align:start;vertical-align:top}.summary-table th{background:var(--tint)}
.badge{display:inline-block;margin-inline-start:.4rem;padding:0 .4rem;border:1px solid currentColor;border-radius:.3rem;font-size:.75rem;font-weight:700;letter-spacing:.04em;vertical-align:middle}
.badge-stale{color:#b3261e}.badge-unverified,.badge-contested{color:#8a5a00}@media(prefers-color-scheme:dark){.badge-stale{color:#ffb4ab}.badge-unverified,.badge-contested{color:#ffd27a}}
.review-line{font-weight:700}pre.mermaid{overflow:auto;padding:.65rem;background:var(--tint);white-space:pre}
@media print{main{max-width:none;padding:0}.card,nav{border-radius:0}.entry,figure{break-inside:avoid}.board-zoom,.board-zoom+label,.board-help{display:none}.board-window{max-block-size:none;overflow:visible}.board-svg{max-width:100%}}
`;

/** Render a validated architectural workspace as a standalone, script-free HTML document. */
export function exportThreatModelHtml(workspace: ThreatModelWorkspace, options?: ThreatModelExportOptions): string {
	const report = buildThreatModelReport(workspace, options);
	const projectTitle = fallbackLabel(report.project);
	const scopeTitleCounts = new Map<string, number>();
	for (const scope of report.scopes) {
		const label = collapseLabel(scope.title);
		scopeTitleCounts.set(label, (scopeTitleCounts.get(label) ?? 0) + 1);
	}
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Architectural threat model: ${escapeHtml(projectTitle)}</title>
<style>${STYLES}</style>
</head>
<body>
<main>
<header>
<span class="eyebrow">Architectural threat model</span>
<h1>${escapeHtml(projectTitle)}</h1>
<p class="review-line">${escapeHtml(report.reviewLine)}</p>
<p class="notice">${escapeHtml(REPORT_NOTE)}</p>
${renderFacts(report.facts)}
</header>
<section class="card" id="provenance" aria-labelledby="provenance-heading"><h2 id="provenance-heading">Provenance</h2>
${renderFacts(report.provenance)}
</section>
${renderSummary(report.summary)}
<nav aria-labelledby="scope-nav"><h2 id="scope-nav">Scopes</h2>
${renderNavigation(report.scopes)}
<p><a href="#evidence">Evidence register</a></p>
</nav>
${report.scopes.map((scope) => renderScope(scope, scopeTitleCounts)).join("\n")}
<section class="card" id="evidence"><h2>Evidence register</h2>
${report.evidence.length ? report.evidence.map(renderEntry).join("\n") : "<p>No evidence was recorded.</p>"}
</section>
</main>
</body>
</html>
`;
}

function renderNavigation(scopes: ReportScope[]): string {
	const lines = ["<ul>"];
	let depth = 0;
	for (const [index, scope] of scopes.entries()) {
		if (scope.depth > depth) lines.push("<ul>");
		else if (index > 0) lines.push("</li>", ...Array.from({ length: depth - scope.depth }, () => "</ul></li>"));
		depth = scope.depth;
		lines.push(`<li><a href="#${scope.anchor}">${escapeHtml(fallbackLabel(scope.title))}</a>`);
	}
	lines.push("</li>", ...Array.from({ length: depth }, () => "</ul></li>"), "</ul>");
	return lines.join("\n");
}

function renderScope(scope: ReportScope, scopeTitleCounts: ReadonlyMap<string, number>): string {
	const collapsedTitle = collapseLabel(scope.title);
	const scopeRegionLabel =
		(scopeTitleCounts.get(collapsedTitle) ?? 0) > 1
			? `${collapsedTitle} (${collapseLabel(scope.id) === "Unnamed" ? scope.anchor : collapseLabel(scope.id)})`
			: collapsedTitle;
	return `<section class="card" id="${scope.anchor}">
<h2>${escapeHtml(fallbackLabel(scope.title))}${scope.status.freshness.status === "stale" ? badge("STALE") : ""}</h2>
<p class="prose">${escapeHtml(scope.description)}</p>
${renderFacts([
	...statusFacts(scope.status),
	["Scope ID", [{ text: scope.id }]],
	["Parent", scope.parent ? [scope.parent] : []],
	["Evidence", scope.evidence],
])}
<div class="group"><h3>Data flow diagrams</h3>
<p class="muted">Modeled data flows, not a runtime trace. Each diagram row shows one modeled flow from its source trust zone to its destination trust zone. Repeated zone labels are separate endpoints in the layout, not new zones. The Mermaid diagram below preserves component connections and scope continuations.</p>
${scope.diagrams
	.map((diagram, i) => renderDiagram(diagram, scope.anchor, scopeRegionLabel, i + 1, scope.diagrams.length))
	.join("\n")}
</div>
${scope.groups
	.map(
		({ title, entries }) =>
			`<div class="group"><h3>${escapeHtml(fallbackLabel(title))}</h3>\n${entries.map(renderEntry).join("\n")}\n</div>`,
	)
	.join("\n")}
<p><a href="#scope-nav">Back to scopes</a></p>
</section>`;
}

function renderDiagram(
	diagram: Diagram,
	scopeAnchor: string,
	scopeLabel: string,
	index: number,
	total: number,
): string {
	const flows = diagram.flows.map(
		({ title, from, to, dataCategories }) => `<li class="flow">
<strong>${escapeHtml(fallbackLabel(title))}</strong><div class="zones"><span class="zone">${escapeHtml(fallbackLabel(from))}</span><span aria-hidden="true">→</span><span class="sr-only"> to </span><span class="zone">${escapeHtml(fallbackLabel(to))}</span></div>
${dataCategories.length ? `<span class="muted">Data categories: ${dataCategories.map(escapeHtml).join(", ")}</span>` : ""}</li>`,
	);
	return `<figure>
<figcaption>View ${index} of ${total}</figcaption>
${flows.length ? renderFlowBoard(diagram.flows, `${scopeAnchor}-view-${index}`, scopeLabel, index, total) : ""}
${diagram.components.length ? `<p class="muted">Components in this view</p><ul class="components">${diagram.components.map((item) => `<li class="component">${escapeHtml(fallbackLabel(item))}</li>`).join("")}</ul>` : ""}
${flows.length ? `<p class="muted">Full flow list (source trust zone first, destination second)</p><ul class="flow-list" role="list">${flows.join("\n")}</ul>` : "<p>No modeled data flows in this view.</p>"}
<p class="muted">Mermaid data flow diagram. This file loads no scripts, so the diagram is shown as Mermaid text; paste it into any Mermaid renderer to draw it.</p>
<pre class="mermaid">${escapeHtml(diagram.source)}</pre>
</figure>`;
}

function renderFlowBoard(
	flows: Diagram["flows"],
	boardId: string,
	scopeLabel: string,
	index: number,
	total: number,
): string {
	// One independent row per modeled flow avoids merging zones that happen to share a label.
	const shown = flows.slice(0, MAX_BOARD_FLOWS);
	const omitted = flows.length - shown.length;
	const height = (omitted > 0 ? 68 : 46) + shown.length * 68;
	const rows = shown.map(
		({ title, from, to }, rowIndex) => `<g transform="translate(0 ${38 + rowIndex * 68})">
<text x="410" y="16" clip-path="url(#${boardId}-title)">${boardLabel(title, 50)}</text>
<rect class="board-zone" x="24" y="25" width="296" height="32" rx="6"/>
<text x="172" y="46" clip-path="url(#${boardId}-source)">${boardLabel(from, 24)}</text>
<path class="board-arrow" d="M334 40H474V33L486 41L474 49V42H334Z"/>
<rect class="board-zone" x="500" y="25" width="296" height="32" rx="6"/>
<text x="648" y="46" clip-path="url(#${boardId}-target)">${boardLabel(to, 24)}</text>
</g>`,
	);
	return `<details class="flow-board" open>
<summary>Trust-zone diagram</summary>
<p id="${boardId}-help" class="board-help muted">Scroll to pan, or focus the diagram and use the arrow keys. Full labels and data categories are in the flow list.</p>
${omitted > 0 ? `<p class="notice">Diagram shows the first ${shown.length} of ${flows.length} flows in this view. The full list below includes all ${flows.length}.</p>` : ""}
<input class="board-zoom" type="checkbox" id="${boardId}-zoom"><label for="${boardId}-zoom">Enlarge diagram (150%)</label>
<div class="board-window" tabindex="0" role="region" aria-label="Scrollable trust-zone diagram: ${escapeHtml(scopeLabel)}, view ${index} of ${total}" aria-describedby="${boardId}-help">
<svg class="board-svg" viewBox="0 0 820 ${height}" role="img" aria-label="Modeled trust-zone flows, view ${index} of ${total}" focusable="false">
<defs>
<clipPath id="${boardId}-title"><rect x="24" y="0" width="772" height="24"/></clipPath>
<clipPath id="${boardId}-source"><rect x="32" y="25" width="280" height="32"/></clipPath>
<clipPath id="${boardId}-target"><rect x="508" y="25" width="280" height="32"/></clipPath>
</defs>
<text class="board-heading" x="172" y="25">Source trust zone</text>
<text class="board-heading" x="648" y="25">Destination trust zone</text>
${rows.join("\n")}
${omitted > 0 ? `<text class="board-heading" x="410" y="${50 + shown.length * 68}">Showing first ${shown.length} of ${flows.length} modeled flows (${omitted} more in list below)</text>` : ""}
</svg>
</div>
</details>`;
}

function boardLabel(text: string, limit: number): string {
	const normalized = collapseLabel(text);
	const segments = Array.from(GRAPHEMES.segment(normalized), ({ segment }) => segment);
	let total = 0;
	for (const segment of segments) total += WIDE_GRAPHEME.test(segment) ? 2 : 1;
	if (total <= limit) return escapeHtml(normalized);
	const budget = Math.max(0, limit - 1);
	let used = 0;
	let out = "";
	for (const segment of segments) {
		const width = WIDE_GRAPHEME.test(segment) ? 2 : 1;
		if (used + width > budget) break;
		used += width;
		out += segment;
	}
	return escapeHtml(`${out}…`);
}

function collapseLabel(text: string): string {
	return (
		text
			.replace(/\s+/gu, " ")
			.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, "")
			.replace(/\s+/gu, " ")
			.trim() || "Unnamed"
	);
}

function fallbackLabel(text: string): string {
	return text.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, "").trim() ? text : "Unnamed";
}

function renderSummary({ kinds, mitigations, attention }: ThreatModelReport["summary"]): string {
	return `<section class="card" id="review-summary" aria-labelledby="review-summary-heading"><h2 id="review-summary-heading">Review summary</h2>
${renderTable(
	"Review status by record kind",
	["Record kind", "Records", "Reviewed", "Contested", "Draft", "Stale", "Unverified"],
	kinds.map((row) => [
		escapeHtml(KIND_LABELS[row.kind]),
		...[row.total, row.reviewed, row.contested, row.draft, row.stale, row.unverified].map(String),
	]),
)}
<h3>Ranked mitigations</h3>
${
	mitigations.length
		? renderTable(
				"Mitigations by recorded priority",
				["Priority", "Mitigation", "Scenario", "Review", "Freshness"],
				mitigations.map((row) => [
					escapeHtml(row.priority ?? "unranked"),
					rowLink(row),
					row.scenario ? linkText(row.scenario.text, row.scenario.anchor) : "",
					escapeHtml(REVIEW_LABELS[row.status.review]),
					freshnessBadge(row.status),
				]),
			)
		: "<p>No mitigations were recorded.</p>"
}
<h3>Needs review</h3>
${
	attention.length
		? `<p class="muted">Stale, contested, unreviewed and unverified records, most urgent first.</p>\n${renderTable(
				"Records that need review",
				["Record", "Kind", "Review", "Freshness"],
				attention.map((row) => [
					rowLink(row),
					escapeHtml(KIND_LABELS[row.kind]),
					escapeHtml(REVIEW_LABELS[row.status.review]),
					`${freshnessBadge(row.status)} ${escapeHtml(row.status.freshness.detail)}`,
				]),
			)}`
		: "<p>Every record has a reviewer decision and fresh evidence.</p>"
}
</section>`;
}

/** Cells are already-escaped HTML fragments. */
function renderTable(caption: string, headers: string[], rows: string[][]): string {
	return `<table class="summary-table"><caption class="sr-only">${escapeHtml(caption)}</caption>
<thead><tr>${headers.map((header) => `<th scope="col">${escapeHtml(header)}</th>`).join("")}</tr></thead>
<tbody>
${rows.map((cells) => `<tr>${cells.map((cell) => `<td>${cell}</td>`).join("")}</tr>`).join("\n")}
</tbody></table>`;
}

function rowLink(row: ReportRow): string {
	return linkText(row.title, row.anchor);
}

function linkText(text: string, anchor: string | undefined): string {
	const label = escapeHtml(fallbackLabel(text));
	return anchor ? `<a href="#${anchor}">${label}</a>` : label;
}

function freshnessBadge({ freshness }: ReportStatus): string {
	const label = escapeHtml(FRESHNESS_LABELS[freshness.status]);
	return freshness.status === "fresh" ? label : `<span class="badge badge-${freshness.status}">${label}</span>`;
}

function badge(flag: string): string {
	return `<span class="badge badge-${flag.toLowerCase()}">${escapeHtml(flag)}</span>`;
}

function statusFacts(status: ReportStatus): ReportEntry["facts"] {
	return [
		["Review", [{ text: REVIEW_LABELS[status.review] }]],
		["Freshness", [{ text: `${FRESHNESS_LABELS[status.freshness.status]}: ${status.freshness.detail}` }]],
	];
}

function renderEntry(entry: ReportEntry): string {
	return `<article class="entry"${entry.anchor ? ` id="${entry.anchor}"` : ""}>
<h4>${escapeHtml(fallbackLabel(entry.title))}${entry.flag ? badge(entry.flag) : ""}</h4>
${entry.description ? `<p class="prose">${escapeHtml(entry.description)}</p>` : ""}
${renderFacts([...(entry.status ? statusFacts(entry.status) : []), ...entry.facts])}
</article>`;
}

function renderFacts(facts: ReportEntry["facts"]): string {
	const content = facts
		.filter(([, items]) => items.length > 0)
		.map(
			([label, items]) =>
				`<dt>${escapeHtml(label)}</dt><dd>${items.map(({ text, anchor }) => (anchor ? `<a href="#${anchor}">${escapeHtml(fallbackLabel(text))}</a>` : escapeHtml(text))).join(", ")}</dd>`,
		);
	return content.length ? `<dl>${content.join("\n")}</dl>` : "";
}

function escapeHtml(text: string): string {
	return text
		.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, (character) => (character === "\n" || character === "\t" ? character : ""))
		.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);
}
