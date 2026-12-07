import type { Evidence, Scope } from "../architecture.ts";
import { compileMermaidDfd } from "../dfd/mermaid-compiler.ts";
import type { ModelRecordRef } from "../review.ts";
import { summarizeContestReview } from "../risk/prioritizer.ts";
import type { MitigationPriority } from "../risk.ts";
import type { EvidenceFreshness } from "../workspace/staleness.ts";
import { listRecordedOverrideDecisionIds } from "../workspace/validation.ts";
import type { ModelRecords, StageCompletion, StageId, ThreatModelWorkspace } from "../workspace.ts";

export interface ThreatModelExportOptions {
	/**
	 * Host-computed evidence freshness for this workspace revision (from `checkWorkspaceFreshness`).
	 * Omitted: every checkable evidence item is reported as not checked.
	 */
	evidenceFreshness?: readonly EvidenceFreshness[];
}

export interface ReportValue {
	text: string;
	anchor?: string;
}

/** Review outcome of one model record, derived from attributed contests and decisions. */
export type ReviewStatus =
	| "draft"
	| "contested"
	| "accepted"
	| "rejected"
	| "deferred"
	| "revision-requested"
	| "edited"
	| "reviewer-supplied";

/** Freshness of a record's evidence at the host's last check; only "fresh" may be read as current. */
export interface ReportFreshness {
	status: "fresh" | "stale" | "unverified";
	detail: string;
}

export interface ReportStatus {
	review: ReviewStatus;
	freshness: ReportFreshness;
}

export interface ReportEntry {
	title: string;
	anchor?: string;
	description: string;
	/** Absent only for contest and decision records, which are review history themselves. */
	status?: ReportStatus;
	/** Uppercase marker shown next to the title when the record must not be read as current. */
	flag?: string;
	facts: [label: string, values: ReportValue[]][];
}

export interface ReportScope {
	anchor: string;
	depth: number;
	title: string;
	description: string;
	id: string;
	status: ReportStatus;
	parent?: ReportValue;
	evidence: ReportValue[];
	diagrams: {
		source: string;
		components: string[];
		flows: { title: string; from: string; to: string; dataCategories: string[] }[];
	}[];
	groups: { title: string; entries: ReportEntry[] }[];
}

export interface ReportRow {
	kind: ModelRecordRef["kind"];
	id: string;
	title: string;
	anchor?: string;
	status: ReportStatus;
	priority?: MitigationPriority["priority"];
	scenario?: ReportValue;
}

export interface ReportKindSummary {
	kind: ModelRecordRef["kind"];
	total: number;
	reviewed: number;
	contested: number;
	draft: number;
	stale: number;
	unverified: number;
}

export interface ThreatModelReport {
	project: string;
	/** One line stating that the model is AI-drafted and how much of it a reviewer has decided on. */
	reviewLine: string;
	provenance: ReportEntry["facts"];
	facts: ReportEntry["facts"];
	summary: { kinds: ReportKindSummary[]; mitigations: ReportRow[]; attention: ReportRow[] };
	scopes: ReportScope[];
	evidence: ReportEntry[];
}

export const REPORT_NOTE =
	"AI-drafted architectural model. Priorities are qualitative planning judgments, not severity scores. An unknown control is not an absent control. Only evidence marked fresh matched the source or graph at the host's last check; stale, unverified and not-checked evidence must not be read as current.";

export const REVIEW_LABELS: Record<ReviewStatus, string> = {
	draft: "Draft (not reviewed)",
	contested: "Contested (open contest)",
	accepted: "Accepted",
	rejected: "Rejected",
	deferred: "Deferred",
	"revision-requested": "Revision requested",
	edited: "Edited by reviewer",
	"reviewer-supplied": "Supplied by reviewer",
};

export const FRESHNESS_LABELS: Record<ReportFreshness["status"], string> = {
	fresh: "Fresh",
	stale: "STALE",
	unverified: "Unverified",
};

export const KIND_LABELS: Record<ModelRecordRef["kind"], string> = {
	scenario: "Threat scenario",
	"mitigation-priority": "Mitigation",
	"control-observation": "Control observation",
	"impact-assessment": "Impact assessment",
	evidence: "Evidence",
	"data-flow": "Data flow",
	"trust-zone": "Trust zone",
	objective: "Business objective",
	scope: "Scope",
};

const KIND_ORDER = Object.keys(KIND_LABELS) as ModelRecordRef["kind"][];
const PRIORITY_ORDER: readonly MitigationPriority["priority"][] = ["now", "next", "later", "unranked"];
const MAX_LISTED_COMPONENTS = 50;
const MAX_LISTED_EVIDENCE = 5;

type EvidenceCheck = {
	status: "fresh" | "stale" | "unavailable" | "unverified" | "attributed" | "inference" | "not-checked";
	reason?: string;
};

/** Build one deterministic report projection shared by Markdown and standalone HTML. */
export function buildThreatModelReport(
	workspace: ThreatModelWorkspace,
	options?: ThreatModelExportOptions,
): ThreatModelReport {
	const { records } = workspace;
	const scopeIndex = new Map(records.scopes.map((scope) => [scope.id, scope]));
	const root = scopeIndex.get(workspace.rootScopeId);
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
	const evidenceRefs = (ids: string[]): ReportValue[] =>
		sorted(ids).map((id) => ({ text: id, anchor: evidenceIndex.get(id)?.anchor }));
	const checks = indexEvidenceChecks(records.evidence, options?.evidenceFreshness);
	const tracker = createRowTracker(
		reviewIndex(workspace),
		checks,
		(id) => scopeAnchors.get(id),
		(id) => evidenceIndex.get(id)?.anchor,
	);
	const objectives = new Map(records.objectives.map((objective) => [objective.id, objective]));
	const zones = new Map(records.trustZones.map((zone) => [zone.id, nonEmptyLabel(zone.title)]));
	const localZones = grouped(byId(records.trustZones), (zone) => zone.scopeId);
	const flowsByScope = grouped(byId(records.dataFlows), (flow) => flow.scopeId);
	const flows = new Map(records.dataFlows.map((flow) => [flow.id, flow]));
	const graphLabels = new Map(workspace.flowGraph.nodes.map(({ id, label }) => [id, label]));
	const scopedGroups = buildScopedReview(records, visited, evidenceRefs, tracker);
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
			sorted(owner.objectiveIds).flatMap((id): ReportEntry[] => {
				const objective = objectives.get(id);
				if (!objective || seenObjectives.has(id)) return [];
				seenObjectives.add(id);
				return [
					tracker.entry({ kind: "objective", id }, nonEmptyLabel(objective.title), objective.evidenceIds, {
						description: objective.description,
						facts: entryFacts(objective.id, evidenceRefs(objective.evidenceIds), [
							"Inherited from",
							owner === scope ? [] : [scopeRef(owner)],
						]),
					}),
				];
			}),
		);
		const groups = [
			{ title: "Business objectives", entries: objectiveEntries },
			{
				title: "Trust zones",
				entries: scopesWithContext.flatMap((owner) =>
					(localZones.get(owner.id) ?? []).map((zone) =>
						tracker.entry({ kind: "trust-zone", id: zone.id }, nonEmptyLabel(zone.title), zone.evidenceIds, {
							description: "",
							facts: entryFacts(
								zone.id,
								evidenceRefs(zone.evidenceIds),
								["Trust assumptions", values(zone.trustAssumptions)],
								["Inherited from", owner === scope ? [] : [scopeRef(owner)]],
							),
						}),
					),
				),
			},
			{
				title: "Modeled data flows",
				entries: (flowsByScope.get(scope.id) ?? []).map((flow) =>
					tracker.entry({ kind: "data-flow", id: flow.id }, nonEmptyLabel(flow.title), flow.evidenceIds, {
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
					}),
				),
			},
			...(scopedGroups.get(scope.id) ?? []),
		].filter(({ entries }) => entries.length > 0);
		const parent = scopesWithContext[1];
		const diagrams = compileMermaidDfd(workspace.flowGraph, records, scope.id).map((shard) => ({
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
		}));
		return {
			anchor: scopeAnchors.get(scope.id) ?? "",
			depth,
			title: nonEmptyLabel(scope.title),
			description: scope.description,
			id: scope.id,
			status: tracker.row({ kind: "scope", id: scope.id }, nonEmptyLabel(scope.title), scope.evidenceIds).status,
			parent: parent && scopeRef(parent),
			evidence: evidenceRefs(scope.evidenceIds),
			diagrams,
			groups,
		};
	});
	const evidenceEntries = evidence.map((item) => tracker.evidence(item, evidenceFacts(item.provenance, evidenceRefs)));
	const scenarioIds = new Set(records.scenarios.filter(({ scopeId }) => visited.has(scopeId)).map(({ id }) => id));
	const priorities = records.mitigationPriorities.filter(({ scenarioId }) => scenarioIds.has(scenarioId));
	const rows = tracker.rows();
	return {
		project: nonEmptyLabel(workspace.flowGraph.project.name),
		reviewLine: reviewLine(rows),
		provenance: provenanceFacts(workspace, ordered, options?.evidenceFreshness),
		facts: [
			[
				"Mitigation priorities",
				PRIORITY_ORDER.map((priority) => ({
					text: `${priority}: ${priorities.filter((item) => item.priority === priority).length}`,
				})),
			],
		],
		summary: summarize(rows),
		scopes,
		evidence: evidenceEntries,
	};
}

function indexEvidenceChecks(
	evidence: readonly Evidence[],
	reported: readonly EvidenceFreshness[] | undefined,
): Map<string, EvidenceCheck> {
	const results = new Map<string, EvidenceCheck>();
	for (const result of reported ?? []) {
		if (!results.has(result.evidenceId)) results.set(result.evidenceId, checkOf(result));
	}
	const checks = new Map<string, EvidenceCheck>();
	for (const { id, provenance } of evidence) {
		// Attribution is never promoted to a checked observation, whatever a report says.
		if (provenance.kind === "documentation" || provenance.kind === "stakeholder") {
			checks.set(id, { status: "attributed" });
			continue;
		}
		const result = results.get(id);
		checks.set(id, result?.status === "attributed" || result === undefined ? { status: "not-checked" } : result);
	}
	return checks;
}

function checkOf(result: EvidenceFreshness): EvidenceCheck {
	switch (result.status) {
		case "attributed":
		case "inference":
			return { status: result.status };
		default:
			return { status: result.status, reason: result.reason.replaceAll("-", " ") };
	}
}

/** Display freshness for one evidence item. */
function evidenceFreshness(check: EvidenceCheck): ReportFreshness {
	switch (check.status) {
		case "fresh":
			return { status: "fresh", detail: "matched the source or graph at the last check" };
		case "stale":
			return { status: "stale", detail: `changed since it was cited (${check.reason})` };
		case "unavailable":
			return { status: "stale", detail: `could not be checked (${check.reason})` };
		case "unverified":
			return { status: "unverified", detail: `not checked in the last pass (${check.reason})` };
		case "attributed":
			return { status: "unverified", detail: "attributed statement; cannot be checked against source" };
		case "inference":
			return { status: "unverified", detail: "inference, not a direct observation; its basis is not stale" };
		case "not-checked":
			return { status: "unverified", detail: "freshness was not checked for this export" };
	}
}

/** A record is current only if it cites checked evidence and none of its evidence is stale or unchecked. */
function recordFreshness(evidenceIds: readonly string[], checks: ReadonlyMap<string, EvidenceCheck>): ReportFreshness {
	const ids = [...new Set(evidenceIds)].sort(compareText);
	if (!ids.length) return { status: "unverified", detail: "no evidence cited" };
	const statuses = ids.map((id) => ({ id, status: checks.get(id)?.status ?? "not-checked" }));
	const stale = statuses.filter(({ status }) => status === "stale" || status === "unavailable").map(({ id }) => id);
	if (stale.length) return { status: "stale", detail: `cites stale or unavailable evidence: ${listed(stale)}` };
	const unchecked = statuses.filter(({ status }) => status === "unverified" || status === "not-checked");
	if (unchecked.length) {
		return { status: "unverified", detail: `cites unchecked evidence: ${listed(unchecked.map(({ id }) => id))}` };
	}
	if (!statuses.some(({ status }) => status === "fresh")) {
		return { status: "unverified", detail: "cites only attributed or inferred evidence" };
	}
	return { status: "fresh", detail: "all checkable evidence matched at the last check" };
}

function listed(ids: readonly string[]): string {
	const shown = ids.slice(0, MAX_LISTED_EVIDENCE).join(", ");
	return ids.length > MAX_LISTED_EVIDENCE ? `${shown} and ${ids.length - MAX_LISTED_EVIDENCE} more` : shown;
}

function reviewIndex(workspace: ThreatModelWorkspace): (ref: ModelRecordRef) => ReviewStatus {
	const { contests, decisions } = workspace.records;
	const key = ({ kind, id }: ModelRecordRef) => `${kind}:${id}`;
	const openIds = new Set(summarizeContestReview(contests, decisions).openContestIds);
	const contested = new Set(contests.filter(({ id }) => openIds.has(id)).map(({ target }) => key(target)));
	const latest = new Map<string, ModelRecords["decisions"][number]>();
	// Same ordering as the review history; stored timestamps are compared as recorded text.
	for (const decision of decisions.toSorted(
		(a, b) => compareText(a.decidedAt, b.decidedAt) || compareText(a.id, b.id),
	)) {
		latest.set(key(decision.target), decision);
	}
	const overrideIds = listRecordedOverrideDecisionIds(workspace);
	const supplied = new Set([...contests, ...decisions].flatMap(({ evidenceIds }) => evidenceIds));
	return (ref) => {
		const id = key(ref);
		if (contested.has(id)) return "contested";
		const decision = latest.get(id);
		switch (decision?.outcome) {
			case "accept":
				return "accepted";
			case "reject":
				return "rejected";
			case "defer":
				return "deferred";
			case "revise":
				return overrideIds.has(decision.id) ? "edited" : "revision-requested";
			case undefined:
				return ref.kind === "evidence" && supplied.has(ref.id) ? "reviewer-supplied" : "draft";
		}
	};
}

type EntryBody = Pick<ReportEntry, "description" | "facts">;

interface RowTracker {
	row(ref: ModelRecordRef, title: string, evidenceIds: readonly string[]): ReportRow;
	entry(
		ref: ModelRecordRef,
		title: string,
		evidenceIds: readonly string[],
		body: EntryBody,
		extra?: Partial<ReportRow>,
	): ReportEntry;
	evidence(item: Evidence, facts: ReportEntry["facts"]): ReportEntry;
	rows(): ReportRow[];
}

function createRowTracker(
	review: (ref: ModelRecordRef) => ReviewStatus,
	checks: ReadonlyMap<string, EvidenceCheck>,
	scopeAnchor: (id: string) => string | undefined,
	evidenceAnchor: (id: string) => string | undefined,
): RowTracker {
	const rows = new Map<string, ReportRow>();
	let next = 0;
	const register = (
		ref: ModelRecordRef,
		title: string,
		freshness: ReportFreshness,
		extra?: Partial<ReportRow>,
	): { row: ReportRow; created: boolean } => {
		const key = `${ref.kind}:${ref.id}`;
		const existing = rows.get(key);
		if (existing) return { row: existing, created: false };
		const anchor =
			ref.kind === "scope"
				? scopeAnchor(ref.id)
				: ref.kind === "evidence"
					? evidenceAnchor(ref.id)
					: `record-${++next}`;
		const row: ReportRow = { ...extra, ...ref, title, anchor, status: { review: review(ref), freshness } };
		rows.set(key, row);
		return { row, created: true };
	};
	const flagged = (status: ReportStatus, evidence: boolean): string | undefined =>
		status.freshness.status === "stale"
			? "STALE"
			: evidence && status.freshness.status === "unverified"
				? "UNVERIFIED"
				: status.review === "contested"
					? "CONTESTED"
					: undefined;
	return {
		row: (ref, title, evidenceIds) => register(ref, title, recordFreshness(evidenceIds, checks)).row,
		entry: (ref, title, evidenceIds, body, extra) => {
			const { row, created } = register(ref, title, recordFreshness(evidenceIds, checks), extra);
			// Inherited records repeat under child scopes; only the first occurrence carries the link target.
			return {
				...body,
				title,
				anchor: created ? row.anchor : undefined,
				status: row.status,
				flag: flagged(row.status, false),
			};
		},
		evidence: (item, facts) => {
			const title = nonEmptyLabel(item.id);
			const check = checks.get(item.id) ?? { status: "not-checked" };
			const { row } = register({ kind: "evidence", id: item.id }, title, evidenceFreshness(check));
			return {
				title,
				description: item.summary,
				anchor: row.anchor,
				status: row.status,
				flag: flagged(row.status, true),
				facts,
			};
		},
		rows: () => [...rows.values()],
	};
}

function buildScopedReview(
	records: ModelRecords,
	scopeIds: ReadonlySet<string>,
	evidenceRefs: (ids: string[]) => ReportValue[],
	tracker: RowTracker,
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
	const controlIndex = new Map(records.controlObservations.map((item) => [item.id, item]));
	const impactIndex = new Map(records.impactAssessments.map((item) => [item.id, item]));
	const openContests = new Set(summarizeContestReview(records.contests, records.decisions).openContestIds);
	for (const id of scopeIds) {
		const scenarios = scenariosByScope.get(id) ?? [];
		const scenarioRefs = new Map<string, ReportValue>();
		add(
			id,
			"Architectural scenarios",
			scenarios.map((scenario) => {
				const entry = tracker.entry(
					{ kind: "scenario", id: scenario.id },
					nonEmptyLabel(scenario.title),
					scenario.evidenceIds,
					{
						description: scenario.concern,
						facts: entryFacts(
							scenario.id,
							evidenceRefs(scenario.evidenceIds),
							["Assumptions", values(scenario.architecturalAssumptions)],
							["Objective IDs", values(sorted(scenario.objectiveIds))],
							["Trust zone IDs", values(sorted(scenario.trustZoneIds))],
							["Data flow IDs", values(sorted(scenario.dataFlowIds))],
						),
					},
				);
				scenarioRefs.set(scenario.id, { text: entry.title, anchor: entry.anchor });
				return entry;
			}),
		);
		add(
			id,
			"Control observations",
			scenarios.flatMap((scenario) =>
				(controls.get(scenario.id) ?? []).map((item) =>
					tracker.entry(
						{ kind: "control-observation", id: item.id },
						nonEmptyLabel(item.control),
						item.evidenceIds,
						{
							description: item.rationale,
							facts: entryFacts(
								item.id,
								evidenceRefs(item.evidenceIds),
								["State", values([item.state])],
								["Scenario ID", values([scenario.id])],
							),
						},
					),
				),
			),
		);
		add(
			id,
			"Impact assessments",
			scenarios.flatMap((scenario) =>
				(impacts.get(scenario.id) ?? []).map((item) =>
					tracker.entry({ kind: "impact-assessment", id: item.id }, `Impact: ${item.level}`, item.evidenceIds, {
						description: item.consequence,
						facts: entryFacts(
							item.id,
							evidenceRefs(item.evidenceIds),
							["Scenario ID", values([scenario.id])],
							["Objective IDs", values(sorted(item.objectiveIds))],
						),
					}),
				),
			),
		);
		add(
			id,
			"Mitigation priorities",
			scenarios
				.flatMap((scenario) => (priorities.get(scenario.id) ?? []).map((item) => ({ item, scenario })))
				.sort(
					(a, b) =>
						PRIORITY_ORDER.indexOf(a.item.priority) - PRIORITY_ORDER.indexOf(b.item.priority) ||
						compareText(a.item.id, b.item.id),
				)
				.map(({ item, scenario }) => {
					// A rank rests on its scenario, controls and impacts, as in the live rank projection.
					const linkedEvidence = [
						...item.evidenceIds,
						...scenario.evidenceIds,
						...item.controlObservationIds.flatMap((ref) => controlIndex.get(ref)?.evidenceIds ?? []),
						...item.impactAssessmentIds.flatMap((ref) => impactIndex.get(ref)?.evidenceIds ?? []),
					];
					return tracker.entry(
						{ kind: "mitigation-priority", id: item.id },
						nonEmptyLabel(item.recommendation),
						linkedEvidence,
						{
							description: item.rationale,
							facts: entryFacts(
								item.id,
								evidenceRefs(item.evidenceIds),
								["Priority", values([item.priority])],
								["Scenario ID", values([item.scenarioId])],
								["Control observation IDs", values(sorted(item.controlObservationIds))],
								["Impact assessment IDs", values(sorted(item.impactAssessmentIds))],
							),
						},
						{ priority: item.priority, scenario: scenarioRefs.get(scenario.id) },
					);
				}),
		);
		add(
			id,
			"Contests",
			(contests.get(id) ?? []).map((item) => ({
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
			})),
		);
		add(
			id,
			"Decisions",
			(decisions.get(id) ?? []).map((item) => ({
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
			})),
		);
	}
	return sections;
}

function reviewLine(rows: readonly ReportRow[]): string {
	const counts = new Map<ReviewStatus, number>();
	for (const { status } of rows) counts.set(status.review, (counts.get(status.review) ?? 0) + 1);
	const reviewed = rows.filter(({ status }) => isReviewed(status.review)).length;
	const breakdown = (Object.keys(REVIEW_LABELS) as ReviewStatus[])
		.filter((status) => counts.has(status))
		.map((status) => `${counts.get(status)} ${REVIEW_LABELS[status].toLowerCase()}`);
	return `AI-drafted; review status: ${reviewed} of ${rows.length} records reviewed${breakdown.length ? ` (${breakdown.join(", ")})` : ""}.`;
}

function isReviewed(status: ReviewStatus): boolean {
	return status !== "draft" && status !== "contested";
}

function summarize(rows: readonly ReportRow[]): ThreatModelReport["summary"] {
	const kinds = KIND_ORDER.flatMap((kind): ReportKindSummary[] => {
		const matching = rows.filter((row) => row.kind === kind);
		if (!matching.length) return [];
		const count = (predicate: (status: ReportStatus) => boolean) =>
			matching.filter(({ status }) => predicate(status)).length;
		return [
			{
				kind,
				total: matching.length,
				reviewed: count(({ review }) => isReviewed(review)),
				contested: count(({ review }) => review === "contested"),
				draft: count(({ review }) => review === "draft"),
				stale: count(({ freshness }) => freshness.status === "stale"),
				unverified: count(({ freshness }) => freshness.status === "unverified"),
			},
		];
	});
	const byKindAndId = (a: ReportRow, b: ReportRow) =>
		KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) || compareText(a.id, b.id);
	const mitigations = rows
		.filter(({ kind }) => kind === "mitigation-priority")
		.sort(
			(a, b) =>
				PRIORITY_ORDER.indexOf(a.priority ?? "unranked") - PRIORITY_ORDER.indexOf(b.priority ?? "unranked") ||
				compareText(a.id, b.id),
		);
	const attention = rows
		.filter(({ status }) => attentionRank(status) < 4)
		.sort((a, b) => attentionRank(a.status) - attentionRank(b.status) || byKindAndId(a, b));
	return { kinds, mitigations, attention };
}

function attentionRank({ review, freshness }: ReportStatus): number {
	if (freshness.status === "stale") return 0;
	if (review === "contested") return 1;
	if (review === "draft" || review === "revision-requested") return 2;
	if (freshness.status === "unverified") return 3;
	return 4;
}

function provenanceFacts(
	workspace: ThreatModelWorkspace,
	ordered: readonly { scope: Scope }[],
	reported: readonly EvidenceFreshness[] | undefined,
): ReportEntry["facts"] {
	const { project, analysis, warnings, nodes } = workspace.flowGraph;
	// Only the final path segment: the recorded root is an absolute local path.
	const directory = project.root.split(/[\\/]/).findLast((part) => part.trim()) ?? "";
	const scopeIds = new Set(ordered.map(({ scope }) => scope.id));
	const componentIds = new Set(ordered.flatMap(({ scope }) => scope.flowNodeIds));
	const labels = new Map(nodes.map(({ id, label }) => [id, nonEmptyLabel(label)]));
	const components = [...componentIds].map((id) => labels.get(id) ?? nonEmptyLabel(id)).sort(compareText);
	const flowCount = workspace.records.dataFlows.filter(({ scopeId }) => scopeIds.has(scopeId)).length;
	const [root] = ordered;
	// Latest receipt per stage of the report's root scope, in stage order.
	const latest = new Map<StageId, StageCompletion>();
	for (const completion of workspace.completions) {
		if (completion.scopeId !== root.scope.id) continue;
		const previous = latest.get(completion.stage);
		if (previous === undefined || compareText(previous.completedAt, completion.completedAt) < 0)
			latest.set(completion.stage, completion);
	}
	const receipts = [...latest.values()].sort((a, b) => compareText(a.stage, b.stage));
	const checkCounts = new Map<string, number>();
	for (const { status } of reported ?? []) checkCounts.set(status, (checkCounts.get(status) ?? 0) + 1);
	return [
		["Project", values([nonEmptyLabel(project.name)])],
		["Project directory", directory && directory !== project.name ? values([directory]) : []],
		["Git branch", project.gitBranch.trim() ? values([project.gitBranch]) : []],
		["Git commit", project.gitCommit?.trim() ? values([project.gitCommit]) : []],
		["Source scan", project.scannedAt.trim() ? values([project.scannedAt]) : []],
		[
			"Flow analysis",
			analysis ? values([`${analysis.engine}, ${analysis.mode} mode, generated ${analysis.generatedAt}`]) : [],
		],
		[
			"Scope",
			values([
				`${nonEmptyLabel(root.scope.title)}: ${plural(ordered.length, "scope")}, ${plural(componentIds.size, "graph component")}, ${plural(flowCount, "modeled data flow")}`,
			]),
		],
		[
			"Components in scope",
			values(
				components.length > MAX_LISTED_COMPONENTS
					? [
							...components.slice(0, MAX_LISTED_COMPONENTS),
							`and ${components.length - MAX_LISTED_COMPONENTS} more`,
						]
					: components,
			),
		],
		["Stage completions", values(receipts.map(stageCompletionText))],
		["Analysis warnings", values(warnings)],
		[
			"Evidence freshness",
			values([
				reported === undefined
					? "Not checked for this export; no evidence is presented as current"
					: `Checked by the host for this revision: ${
							[...checkCounts]
								.sort(([a], [b]) => compareText(a, b))
								.map(([status, count]) => `${count} ${status}`)
								.join(", ") || "no evidence"
						}`,
			]),
		],
		["Not recorded in the workspace", values(unrecordedProvenance(receipts))],
	];
}

/** "S1 completed <date> by <provider>/<model> (pi <version>)", naming only what the receipt recorded. */
function stageCompletionText({ stage, completedAt, models, piVersion }: StageCompletion): string {
	const servedBy = models ? ` by ${models.map(({ provider, id }) => `${provider}/${id}`).join(" and ")}` : "";
	return `${stage} completed ${completedAt}${servedBy}${piVersion ? ` (pi ${piVersion})` : ""}`;
}

/** Name the receipts recorded without provenance. S7 is assembled by the host, so no model serves it. */
function unrecordedProvenance(receipts: readonly StageCompletion[]): string[] {
	const withoutVersion = receipts.filter(({ piVersion }) => !piVersion).map(({ stage }) => stage);
	const withoutModel = receipts.filter(({ stage, models }) => stage !== "S7" && !models).map(({ stage }) => stage);
	return [
		...(withoutVersion.length ? [`Pi version for ${withoutVersion.join(", ")}`] : []),
		...(withoutModel.length ? [`model and provider for ${withoutModel.join(", ")}`] : []),
	];
}

function plural(count: number, noun: string): string {
	return `${count} ${noun}${count === 1 ? "" : "s"}`;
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

/** Keep a label unless it is empty after removing control and format characters. */
export function nonEmptyLabel(text: string): string {
	return text.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, "").trim() ? text : "Unnamed";
}
