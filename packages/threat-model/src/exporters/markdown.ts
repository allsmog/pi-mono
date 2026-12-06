import type { Evidence, Scope } from "../architecture.ts";
import { compileMermaidDfd } from "../dfd/mermaid-compiler.ts";
import { summarizeContestReview } from "../risk/prioritizer.ts";
import type { MitigationPriority } from "../risk.ts";
import type { ModelRecords, ThreatModelWorkspace } from "../workspace.ts";

export interface ThreatModelExportOptions {
	/** Select a captured revision instead of the current workspace records. */
	snapshotId?: string;
}

interface ReportValue {
	text: string;
	anchor?: string;
}

interface ReportEntry {
	title: string;
	anchor?: string;
	description: string;
	facts: [label: string, values: ReportValue[]][];
}

interface ReportScope {
	anchor: string;
	depth: number;
	title: string;
	description: string;
	id: string;
	parent?: ReportValue;
	evidence: ReportValue[];
	diagrams: {
		source: string;
		components: string[];
		flows: { title: string; from: string; to: string; dataCategories: string[] }[];
	}[];
	diagramNote?: string;
	groups: { title: string; entries: ReportEntry[] }[];
}

interface ThreatModelReport {
	project: string;
	version: string;
	facts: ReportEntry["facts"];
	scopes: ReportScope[];
	evidence: ReportEntry[];
}

const PRIORITY_ORDER: readonly MitigationPriority["priority"][] = ["now", "next", "later", "unranked"];

/** Render a validated architectural workspace as Markdown with local navigation and Mermaid diagrams. */
export function exportThreatModelMarkdown(workspace: ThreatModelWorkspace, options?: ThreatModelExportOptions): string {
	const report = buildThreatModelReport(workspace, options);
	const lines = [
		`# Architectural threat model: ${markdownLabel(report.project)}`,
		"",
		markdownText(report.version),
		"",
		REPORT_NOTE,
		"",
		...markdownFacts(report.facts),
		"",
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
			`## ${markdownLabel(scope.title)}`,
			"",
			markdownText(scope.description),
			"",
		);
		lines.push(
			...markdownFacts([
				["Scope ID", values([scope.id])],
				["Parent", scope.parent ? [scope.parent] : []],
				["Evidence", scope.evidence],
			]),
		);
		lines.push("", "### Data flow diagrams", "");
		if (scope.diagramNote) lines.push(markdownText(scope.diagramNote), "");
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

export const REPORT_NOTE =
	"Priorities are qualitative planning judgments, not severity scores. An unknown control is not an absent control. Evidence is reported as recorded; this export does not verify or refresh it.";

/** Build one deterministic report projection shared by Markdown and standalone HTML. */
export function buildThreatModelReport(
	workspace: ThreatModelWorkspace,
	options?: ThreatModelExportOptions,
): ThreatModelReport {
	const snapshot =
		options?.snapshotId === undefined ? undefined : workspace.snapshots.find(({ id }) => id === options.snapshotId);
	if (options?.snapshotId !== undefined && !snapshot) throw new Error("Unknown threat model snapshot");
	const records = snapshot?.records ?? workspace.records;
	const rootId = snapshot?.scopeId ?? workspace.rootScopeId;
	const scopeIndex = new Map(records.scopes.map((scope) => [scope.id, scope]));
	const root = scopeIndex.get(rootId);
	if (!root) throw new Error("Unknown threat model report scope");
	const children = grouped(byId(records.scopes), (scope) => scope.parentId);
	const ordered: { scope: Scope; depth: number }[] = [];
	const pending = [{ scope: root, depth: 0 }];
	const visited = new Set<string>();
	while (pending.length) {
		const current = pending.pop();
		if (!current) break;
		if (visited.has(current.scope.id)) throw new Error("Invalid threat model scope hierarchy");
		visited.add(current.scope.id);
		ordered.push(current);
		for (const child of [...(children.get(current.scope.id) ?? [])].reverse()) {
			pending.push({ scope: child, depth: current.depth + 1 });
		}
	}
	const scopeAnchors = new Map(ordered.map(({ scope }, i) => [scope.id, `scope-${i + 1}`]));
	const evidence = byId(records.evidence);
	const evidenceIndex = new Map(evidence.map((item, i) => [item.id, { item, anchor: `evidence-${i + 1}` }]));
	const includedEvidence = new Set<string>(snapshot ? [] : evidenceIndex.keys());
	const evidenceRefs = (ids: string[]): ReportValue[] =>
		sorted(ids).map((id) => {
			const evidence = evidenceIndex.get(id);
			if (evidence) includedEvidence.add(id);
			return { text: id, anchor: evidence?.anchor };
		});
	const objectives = new Map(records.objectives.map((objective) => [objective.id, objective]));
	const zones = new Map(records.trustZones.map((zone) => [zone.id, nonEmptyLabel(zone.title)]));
	const localZones = grouped(byId(records.trustZones), (zone) => zone.scopeId);
	const flowsByScope = grouped(byId(records.dataFlows), (flow) => flow.scopeId);
	const flows = new Map(records.dataFlows.map((flow) => [flow.id, flow]));
	const graphLabels = new Map(workspace.flowGraph.nodes.map(({ id, label }) => [id, label]));
	const scopedGroups = buildScopedReview(records, visited, evidenceRefs);
	const scopes = ordered.map(({ scope, depth }): ReportScope => {
		const ancestorIds = new Set([scope.id]);
		const scopesWithContext = [scope];
		for (let parentId = scope.parentId; parentId !== undefined; ) {
			const parent = scopeIndex.get(parentId);
			if (!parent || ancestorIds.has(parentId)) throw new Error("Invalid threat model scope hierarchy");
			ancestorIds.add(parent.id);
			scopesWithContext.push(parent);
			parentId = parent.parentId;
		}
		const scopeRef = (item: Scope): ReportValue => ({
			text: nonEmptyLabel(item.title),
			anchor: scopeAnchors.get(item.id),
		});
		const seenObjectives = new Set<string>();
		const objectiveEntries = scopesWithContext.flatMap((owner) =>
			sorted(owner.objectiveIds).flatMap((id) => {
				const objective = objectives.get(id);
				if (!objective || seenObjectives.has(id)) return [];
				seenObjectives.add(id);
				return [
					{
						title: nonEmptyLabel(objective.title),
						description: objective.description,
						facts: entryFacts(objective.id, evidenceRefs(objective.evidenceIds), [
							"Inherited from",
							owner === scope ? [] : [scopeRef(owner)],
						]),
					},
				];
			}),
		);
		const groups = [
			{ title: "Business objectives", entries: objectiveEntries },
			{
				title: "Trust zones",
				entries: scopesWithContext.flatMap((owner) =>
					(localZones.get(owner.id) ?? []).map((zone) => ({
						title: nonEmptyLabel(zone.title),
						description: "",
						facts: entryFacts(
							zone.id,
							evidenceRefs(zone.evidenceIds),
							["Trust assumptions", values(zone.trustAssumptions)],
							["Inherited from", owner === scope ? [] : [scopeRef(owner)]],
						),
					})),
				),
			},
			{
				title: "Modeled data flows",
				entries: (flowsByScope.get(scope.id) ?? []).map((flow) => ({
					title: nonEmptyLabel(flow.title),
					description: "",
					facts: entryFacts(
						flow.id,
						evidenceRefs(flow.evidenceIds),
						[
							"Trust zones",
							values([
								`${zones.get(flow.sourceZoneId) ?? nonEmptyLabel(flow.sourceZoneId)} → ${zones.get(flow.targetZoneId) ?? nonEmptyLabel(flow.targetZoneId)}`,
							]),
						],
						["Data categories", values(flow.dataCategories)],
					),
				})),
			},
			...(scopedGroups.get(scope.id) ?? []),
		].filter(({ entries }) => entries.length > 0);
		const parent = scopesWithContext[1];
		const diagrams: ReportScope["diagrams"] = [];
		let diagramNote: string | undefined;
		try {
			for (const shard of compileMermaidDfd(workspace.flowGraph, records, scope.id)) {
				diagrams.push({
					source: shard.source,
					components: shard.componentIds.map((id) => nonEmptyLabel(graphLabels.get(id) ?? id)),
					flows: shard.dataFlowIds.flatMap((id) => {
						const flow = flows.get(id);
						return flow
							? [
									{
										title: nonEmptyLabel(flow.title),
										from: zones.get(flow.sourceZoneId) ?? nonEmptyLabel(flow.sourceZoneId),
										to: zones.get(flow.targetZoneId) ?? nonEmptyLabel(flow.targetZoneId),
										dataCategories: [...flow.dataCategories],
									},
								]
							: [];
					}),
				});
			}
		} catch (error) {
			if (!snapshot) throw error;
			diagramNote = "The captured records could not be diagrammed against the current workspace graph.";
		}
		if (!diagrams.length) diagramNote ??= "No data flow diagram is available for this scope.";
		return {
			anchor: scopeAnchors.get(scope.id) ?? "",
			depth,
			title: nonEmptyLabel(scope.title),
			description: scope.description,
			id: scope.id,
			parent: parent && scopeRef(parent),
			evidence: evidenceRefs(scope.evidenceIds),
			diagrams,
			diagramNote,
			groups,
		};
	});
	// Set iteration includes newly added basis references and visits each ID once, even for cyclic attributions.
	for (const id of includedEvidence) {
		const provenance = evidenceIndex.get(id)?.item.provenance;
		if (provenance?.kind === "inference") evidenceRefs(provenance.basisEvidenceIds);
	}
	const scenarioIds = new Set(records.scenarios.filter(({ scopeId }) => visited.has(scopeId)).map(({ id }) => id));
	const priorities = records.mitigationPriorities.filter(({ scenarioId }) => scenarioIds.has(scenarioId));
	return {
		project: nonEmptyLabel(workspace.flowGraph.project.name),
		version: snapshot ? "Captured scope revision" : "Current workspace records",
		facts: [
			...(snapshot
				? ([
						[
							"Snapshot",
							values([
								snapshot.id,
								`Stage ${snapshot.stage}`,
								`Revision ${snapshot.revision}`,
								snapshot.capturedAt,
							]),
						],
						[
							"Diagram basis",
							values(["Captured model records on the current workspace graph, not a historical graph."]),
						],
					] satisfies ReportEntry["facts"])
				: []),
			[
				"Mitigation priorities",
				PRIORITY_ORDER.map((priority) => ({
					text: `${priority}: ${priorities.filter((item) => item.priority === priority).length}`,
				})),
			],
		],
		scopes,
		evidence: evidence
			.filter(({ id }) => includedEvidence.has(id))
			.map((item) => ({
				title: nonEmptyLabel(item.id),
				description: item.summary,
				anchor: evidenceIndex.get(item.id)?.anchor,
				facts: evidenceFacts(item.provenance, evidenceRefs),
			})),
	};
}

function buildScopedReview(
	records: ModelRecords,
	scopeIds: ReadonlySet<string>,
	evidenceRefs: (ids: string[]) => ReportValue[],
): Map<string, ReportScope["groups"]> {
	const sections = new Map<string, ReportScope["groups"]>();
	const add = (scopeId: string, title: string, entries: ReportEntry[]) => {
		if (!entries.length) return;
		const groups = sections.get(scopeId) ?? [];
		groups.push({ title, entries });
		sections.set(scopeId, groups);
	};
	const scenariosByScope = grouped(byId(records.scenarios), (scenario) => scenario.scopeId);
	const controls = grouped(byId(records.controlObservations), (control) => control.scenarioId);
	const impacts = grouped(byId(records.impactAssessments), (impact) => impact.scenarioId);
	const priorities = grouped(byId(records.mitigationPriorities), (priority) => priority.scenarioId);
	const contests = grouped(
		records.contests.toSorted((a, b) => compareText(a.raisedAt, b.raisedAt) || compareText(a.id, b.id)),
		(contest) => contest.scopeId,
	);
	const decisions = grouped(
		records.decisions.toSorted((a, b) => compareText(a.decidedAt, b.decidedAt) || compareText(a.id, b.id)),
		(decision) => decision.scopeId,
	);
	const openContests = new Set(summarizeContestReview(records.contests, records.decisions).openContestIds);
	for (const id of scopeIds) {
		const scenarios = scenariosByScope.get(id) ?? [];
		add(
			id,
			"Architectural scenarios",
			scenarios.map((scenario) => ({
				title: nonEmptyLabel(scenario.title),
				description: scenario.concern,
				facts: entryFacts(
					scenario.id,
					evidenceRefs(scenario.evidenceIds),
					["Assumptions", values(scenario.architecturalAssumptions)],
					["Objective IDs", values(sorted(scenario.objectiveIds))],
					["Trust zone IDs", values(sorted(scenario.trustZoneIds))],
					["Data flow IDs", values(sorted(scenario.dataFlowIds))],
				),
			})),
		);
		add(
			id,
			"Control observations",
			scenarios.flatMap((scenario) =>
				(controls.get(scenario.id) ?? []).map((item) => ({
					title: nonEmptyLabel(item.control),
					description: item.rationale,
					facts: entryFacts(
						item.id,
						evidenceRefs(item.evidenceIds),
						["State", values([item.state])],
						["Scenario ID", values([scenario.id])],
					),
				})),
			),
		);
		add(
			id,
			"Impact assessments",
			scenarios.flatMap((scenario) =>
				(impacts.get(scenario.id) ?? []).map((item) => ({
					title: `Impact: ${item.level}`,
					description: item.consequence,
					facts: entryFacts(
						item.id,
						evidenceRefs(item.evidenceIds),
						["Scenario ID", values([scenario.id])],
						["Objective IDs", values(sorted(item.objectiveIds))],
					),
				})),
			),
		);
		add(
			id,
			"Mitigation priorities",
			scenarios
				.flatMap((scenario) => priorities.get(scenario.id) ?? [])
				.sort(
					(a, b) =>
						PRIORITY_ORDER.indexOf(a.priority) - PRIORITY_ORDER.indexOf(b.priority) || compareText(a.id, b.id),
				)
				.map((item) => ({
					title: nonEmptyLabel(item.recommendation),
					description: item.rationale,
					facts: entryFacts(
						item.id,
						evidenceRefs(item.evidenceIds),
						["Priority", values([item.priority])],
						["Scenario ID", values([item.scenarioId])],
						["Control observation IDs", values(sorted(item.controlObservationIds))],
						["Impact assessment IDs", values(sorted(item.impactAssessmentIds))],
					),
				})),
		);
		add(
			id,
			"Contests",
			(contests.get(id) ?? []).map((item) => {
				if (item.target.kind === "evidence") evidenceRefs([item.target.id]);
				return {
					title: `Contest: ${item.id}`,
					description: item.concern,
					facts: entryFacts(
						item.id,
						evidenceRefs(item.evidenceIds),
						["Status", values([openContests.has(item.id) ? "Open" : "Resolved"])],
						["Target", values([`${item.target.kind}: ${item.target.id}`])],
						["Raised by", values([item.raisedBy])],
						["Raised at", values([item.raisedAt])],
					),
				};
			}),
		);
		add(
			id,
			"Decisions",
			(decisions.get(id) ?? []).map((item) => {
				if (item.target.kind === "evidence") evidenceRefs([item.target.id]);
				return {
					title: `Decision: ${item.outcome}`,
					description: item.rationale,
					facts: entryFacts(
						item.id,
						evidenceRefs(item.evidenceIds),
						["Target", values([`${item.target.kind}: ${item.target.id}`])],
						["Contest ID", item.contestId === undefined ? [] : values([item.contestId])],
						["Decided by", values([item.decidedBy])],
						["Decided at", values([item.decidedAt])],
					),
				};
			}),
		);
	}
	return sections;
}

function evidenceFacts(
	provenance: Evidence["provenance"],
	evidenceRefs: (ids: string[]) => ReportValue[],
): ReportEntry["facts"] {
	switch (provenance.kind) {
		case "source": {
			const lines = provenance.endLine === undefined ? provenance.line : `${provenance.line}–${provenance.endLine}`;
			return [
				["Provenance", values(["Source reference"])],
				["Location", values([`${provenance.file}:${lines}`])],
				["Revision", provenance.revision ? values([provenance.revision]) : []],
				["SHA-256", provenance.sha256 ? values([provenance.sha256]) : []],
			];
		}
		case "flow-graph":
			return [
				["Provenance", values(["Flow graph"])],
				["Graph node IDs", values(sorted(provenance.nodeIds))],
				["Graph edge IDs", values(sorted(provenance.edgeIds))],
			];
		case "documentation":
			return [
				["Provenance", values(["Documentation"])],
				["Reference", values([provenance.reference])],
			];
		case "stakeholder":
			return [
				["Provenance", values(["Stakeholder statement"])],
				["Attributed to", values([provenance.attributedTo])],
			];
		case "inference":
			return [
				["Provenance", values(["Inference (not direct observation)"])],
				["Basis evidence", evidenceRefs(provenance.basisEvidenceIds)],
			];
	}
}

function entryFacts(id: string, evidence: ReportValue[], ...facts: ReportEntry["facts"]): ReportEntry["facts"] {
	return [["ID", values([id])], ...facts, ["Evidence", evidence]];
}

function grouped<T, K>(items: T[], key: (item: T) => K): Map<K, T[]> {
	const groups = new Map<K, T[]>();
	for (const item of items) {
		const id = key(item);
		const group = groups.get(id);
		if (group) group.push(item);
		else groups.set(id, [item]);
	}
	return groups;
}

function values(texts: string[]): ReportValue[] {
	return texts.map((text) => ({ text }));
}

function byId<T extends { id: string }>(records: T[]): T[] {
	return records.toSorted((a, b) => compareText(a.id, b.id));
}

function sorted(items: string[]): string[] {
	return items.toSorted(compareText);
}

function compareText(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function nonEmptyLabel(text: string): string {
	return text.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, "").trim() ? text : "Unnamed";
}

function markdownEntry(entry: ReportEntry): string[] {
	return [
		...(entry.anchor ? [`<a id="${entry.anchor}"></a>`, ""] : []),
		`#### ${markdownLabel(entry.title)}`,
		"",
		...(entry.description ? [markdownText(entry.description), ""] : []),
		...markdownFacts(entry.facts),
		"",
	];
}

function markdownFacts(facts: ReportEntry["facts"]): string[] {
	return facts
		.filter(([, items]) => items.length > 0)
		.map(
			([label, items]) =>
				`- **${label}:** ${items.map(({ text, anchor }) => (anchor ? markdownLink(text, anchor) : markdownText(text))).join(", ")}`,
		);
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
