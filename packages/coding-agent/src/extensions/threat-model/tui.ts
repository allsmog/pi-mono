import {
	type Component,
	Input,
	type TUI,
	truncateToWidth,
	visibleWidth,
	wrapTextWithAnsi,
} from "@earendil-works/pi-tui";
import type { ExtensionContext } from "../../core/extensions/types.ts";
import type { Keybinding, KeybindingsManager } from "../../core/keybindings.ts";
import { DynamicBorder } from "../../modes/interactive/components/dynamic-border.ts";
import { formatKeyText } from "../../modes/interactive/components/keybinding-hints.ts";
import type { Theme } from "../../modes/interactive/theme/theme.ts";
import type { ModelRecordRef, ReviewAction } from "../../threat-model/review.ts";
import { summarizeContestReview } from "../../threat-model/risk/prioritizer.ts";
import type { MitigationPriority } from "../../threat-model/risk.ts";
import { sanitizeToolResult, unwrapUntrustedPayload } from "../../threat-model/security/result-sanitizer.ts";
import { getScopeContext, type ScopeContext } from "../../threat-model/workspace/hierarchy.ts";
import {
	projectLiveMitigationRanks,
	type RecordPostureSummary,
	type ScopeCoverageSummary,
	summarizeRecordPosture,
	summarizeScopeCoverage,
	type WorkspaceEvidenceFreshness,
	type WorkspaceQueryContext,
} from "../../threat-model/workspace/query-engine.ts";
import { listRecordedOverrideDecisionIds } from "../../threat-model/workspace/validation.ts";
import type { StageId, ThreatModelWorkspace, UIFocus } from "../../threat-model/workspace.ts";
import { resolveThreatModelFocus } from "./compaction.ts";
import { renderLevel1ZoneDfd, renderLevel2ScopeDfd, type TerminalDfdView, terminalUnsafeChars } from "./dfd-views.ts";

type InspectorAction =
	| { kind: "drill"; scopeId: string }
	| { kind: "contest"; target: ModelRecordRef; state?: InspectorResumeState }
	| { kind: "review"; review: RecordReview; target: ModelRecordRef; state: InspectorResumeState }
	| { kind: "resolve"; contestId: string; state: InspectorResumeState }
	| { kind: "regenerate"; state?: InspectorResumeState }
	| { kind: "ask"; state: InspectorResumeState; focus: UIFocus }
	| { kind: "export-html"; state: InspectorResumeState };

export interface InspectorResult {
	focus: UIFocus;
	action?: InspectorAction;
}

/** Inspect canonical model records in the native terminal; the host handles persistence and actions. */
export async function inspectThreatModel(
	ctx: ExtensionContext,
	workspace: ThreatModelWorkspace,
	queryContext: WorkspaceQueryContext,
	resume?: InspectorResumeState,
	notice?: string,
): Promise<InspectorResult | undefined> {
	if (ctx.mode !== "tui" || !ctx.hasUI) return undefined;
	return ctx.ui.custom<InspectorResult>(
		(tui, theme, keys, done) =>
			new ThreatModelInspector(workspace, queryContext, tui, theme, keys, done, resume, notice),
		{ blocked: { kind: "question", message: "Inspect threat model" } },
	);
}

const views = {
	Triage: { stage: "S1", binding: "app.threatModel.triage" },
	DFD: { stage: "S2", binding: "app.threatModel.dfd" },
	Scenarios: { stage: "S3", binding: "app.threatModel.scenarios" },
	Mitigations: { stage: "S6", binding: "app.threatModel.mitigations" },
	Scopes: { stage: "S1", binding: "app.threatModel.scopes" },
	Decisions: { stage: "S7", binding: "app.threatModel.decisions" },
} as const;
type View = keyof typeof views;
const viewOrder: readonly View[] = ["Triage", "Scopes", "DFD", "Scenarios", "Mitigations", "Decisions"];

const facets = ["All", "Boundary", "Now", "Unknown", "Contested", "Stale"] as const;
// Review filters cycle on their own binding, so the risk filters keep their order.
const reviewFacets = [
	"All",
	"Needs review",
	"Draft",
	"Revision requested",
	"Accepted",
	"Rejected",
	"Deferred",
	"Edited",
] as const;
type Facet = (typeof facets)[number] | (typeof reviewFacets)[number];
const reviewFacetNames: ReadonlySet<Facet> = new Set(reviewFacets.slice(1));

/** Review status of a record, by the exported report's rules. */
type ReviewStatus = "draft" | "contested" | "revision-requested" | "accepted" | "rejected" | "deferred" | "edited";
const reviewLabels = {
	draft: "Draft",
	contested: "Contested",
	"revision-requested": "Revision requested",
	accepted: "Accepted",
	rejected: "Rejected",
	deferred: "Deferred",
	edited: "Edited",
} as const satisfies Record<ReviewStatus, Facet>;
const needsReview: ReadonlySet<ReviewStatus> = new Set(["draft", "contested", "revision-requested"]);

type RecordReview = Exclude<ReviewAction["kind"], "resolve">;
const reviewBindings = [
	["app.threatModel.accept", "accept"],
	["app.threatModel.reject", "reject"],
	["app.threatModel.defer", "defer"],
	["app.threatModel.requestRevision", "revise"],
] as const satisfies readonly (readonly [Keybinding, RecordReview])[];
const diagramModes = ["Zones", "Scope"] as const;
type DiagramMode = (typeof diagramModes)[number];
const maxSearchLength = 160;

/** Session-local coordinates and controls; never serialized with the model or chat. */
export interface InspectorResumeState {
	scopeId: string;
	view: View;
	selection?: RowIdentity;
	focus: UIFocus;
	unfilteredFocus?: RowIdentity;
	facet: Facet;
	search: string;
	detailVisible: boolean;
	diagramMode: DiagramMode;
}

export type RowIdentity = ModelRecordRef | { kind: "contest" | "decision"; id: string };

const stageViews: Record<StageId, View> = {
	S1: "Scopes",
	S2: "DFD",
	S3: "Scenarios",
	S4: "Scenarios",
	S5: "Mitigations",
	S6: "Mitigations",
	S7: "Decisions",
};
const priorityOrder: Record<MitigationPriority["priority"], number> = { now: 0, next: 1, later: 2, unranked: 3 };
const wideTriageWidth = 92;

type LiveMitigationRank = ReturnType<typeof projectLiveMitigationRanks>[number];
const triageGroups = ["Risk", "Unknown", "Action"] as const;
type TriageGroup = (typeof triageGroups)[number];

interface InspectorRow {
	label: string;
	triageGroup?: TriageGroup;
	highImpact?: boolean;
	detail?: string;
	rankDetail?: string;
	confirmed?: boolean;
	openContestCount?: number;
	boundary?: boolean;
	now?: boolean;
	unknown?: boolean;
	contestId?: string;
	decisionId?: string;
	ref?: ModelRecordRef;
	stage?: StageId;
	childScopeId?: string;
	evidenceIds?: readonly string[];
}

function rowIdentity(row: InspectorRow | undefined): RowIdentity | undefined {
	if (row?.contestId !== undefined) return { kind: "contest", id: row.contestId };
	if (row?.decisionId !== undefined) return { kind: "decision", id: row.decisionId };
	return row?.ref;
}

function modelRow(
	kind: ModelRecordRef["kind"],
	record: { id: string; evidenceIds: readonly string[] },
	label: string,
	detail: string,
	stage: StageId,
): InspectorRow {
	return { label, detail, stage, ref: { kind, id: record.id }, evidenceIds: record.evidenceIds };
}

// Queries are never rendered directly; reject terminal controls before using them.
function editQuery(input: Input, data: string): void {
	const previous = input.getValue();
	input.handleInput(data);
	const value = input.getValue();
	if (value.length > maxSearchLength || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) input.setValue(previous);
}

/** Clip every line to the terminal width, with an ellipsis when there is room for one. */
function fitLines(lines: readonly string[], width: number): string[] {
	return lines.map((line) => truncateToWidth(line, width, width >= 4 ? "…" : ""));
}

const minTerminalTextCache = 2048;
let terminalTextCacheLimit = minTerminalTextCache;
const terminalTextCache = new Map<string, string>();

/** Hold every displayed string of the open model so navigation never re-sanitizes evicted values. */
function sizeTerminalTextCache(workspace: ThreatModelWorkspace): void {
	const records = Object.values(workspace.records).reduce((sum, list) => sum + list.length, 0);
	// A record shows up to a handful of strings (title, detail, IDs, categories); graph nodes show one label.
	terminalTextCacheLimit = Math.max(minTerminalTextCache, 8 * records + workspace.flowGraph.nodes.length);
}

// Redact the complete value before terminal normalization and clipping.
function terminalText(text: string): string {
	const cached = terminalTextCache.get(text);
	if (cached !== undefined) {
		// Refresh recency so the least recently displayed value is evicted first.
		terminalTextCache.delete(text);
		terminalTextCache.set(text, cached);
		return cached;
	}
	const sanitized = sanitizeToolResult(text, { maxBytes: 360 });
	const { truncated } = sanitized;
	const payload = unwrapUntrustedPayload(sanitized);
	const result =
		!payload && truncated
			? "[omitted: value exceeds display limit]"
			: payload.replace(terminalUnsafeChars, " ") + (truncated ? "…" : "");
	for (const oldest of terminalTextCache.keys()) {
		if (terminalTextCache.size < terminalTextCacheLimit) break;
		terminalTextCache.delete(oldest);
	}
	terminalTextCache.set(text, result);
	return result;
}

type Records = ThreatModelWorkspace["records"];
type TargetResolver = (
	target: ModelRecordRef,
	fallbackScopeId: string,
) => { title?: string; scopeId: string; view?: View };

function firstById<T extends { id: string }>(records: readonly T[]): ReadonlyMap<string, T> {
	const index = new Map<string, T>();
	for (const record of records) if (!index.has(record.id)) index.set(record.id, record);
	return index;
}

function lazily<T>(build: () => T): () => T {
	let value: T | undefined;
	return () => {
		value ??= build();
		return value;
	};
}

/** Resolve review targets through ID maps built on first use instead of scanning records for every row. */
function createTargetResolver(records: Records): TargetResolver {
	const objectives = lazily(() => firstById(records.objectives));
	const scopes = lazily(() => firstById(records.scopes));
	const objectiveOwners = lazily(() => {
		const owners = new Map<string, Records["scopes"][number]>();
		for (const scope of records.scopes) {
			for (const id of scope.objectiveIds) if (!owners.has(id)) owners.set(id, scope);
		}
		return owners;
	});
	const trustZones = lazily(() => firstById(records.trustZones));
	const dataFlows = lazily(() => firstById(records.dataFlows));
	const scenarios = lazily(() => firstById(records.scenarios));
	const controls = lazily(() => firstById(records.controlObservations));
	const impacts = lazily(() => firstById(records.impactAssessments));
	const mitigations = lazily(() => firstById(records.mitigationPriorities));
	const evidence = lazily(() => firstById(records.evidence));
	return (target, fallbackScopeId) => {
		// Records with their own scope open in that scope; scenario-linked records open in their scenario's scope.
		const inScope = (record: { title: string; scopeId: string } | undefined, view: View) => ({
			title: record?.title,
			scopeId: record?.scopeId ?? fallbackScopeId,
			view: record ? view : undefined,
		});
		const viaScenario = (record: { scenarioId: string } | undefined, title: string | undefined, view: View) => {
			const scenario = record ? scenarios().get(record.scenarioId) : undefined;
			return { title, scopeId: scenario?.scopeId ?? fallbackScopeId, view: scenario ? view : undefined };
		};
		switch (target.kind) {
			case "objective": {
				const record = objectives().get(target.id);
				const owner = objectiveOwners().get(target.id);
				return { title: record?.title, scopeId: owner?.id ?? fallbackScopeId, view: record ? "Scopes" : undefined };
			}
			case "scope": {
				const record = scopes().get(target.id);
				return {
					title: record?.title,
					scopeId: record?.id ?? fallbackScopeId,
					view: record ? "Scopes" : undefined,
				};
			}
			case "trust-zone":
				return inScope(trustZones().get(target.id), "DFD");
			case "data-flow":
				return inScope(dataFlows().get(target.id), "DFD");
			case "scenario":
				return inScope(scenarios().get(target.id), "Scenarios");
			case "control-observation": {
				const record = controls().get(target.id);
				return viaScenario(record, record?.control, "Scenarios");
			}
			case "impact-assessment": {
				const record = impacts().get(target.id);
				const title = record
					? `Impact [${record.level}]: ${scenarios().get(record.scenarioId)?.title ?? record.scenarioId}`
					: undefined;
				return viaScenario(record, title, "Mitigations");
			}
			case "mitigation-priority": {
				const record = mitigations().get(target.id);
				return viaScenario(record, record?.recommendation, "Mitigations");
			}
			case "evidence":
				return { title: evidence().get(target.id)?.summary, scopeId: fallbackScopeId };
		}
	};
}

function diagramModel(workspace: ThreatModelWorkspace) {
	const { flowGraph, records } = workspace;
	// Both terminal renderers clip labels, so redact here while complete values are still available.
	return {
		graph: { ...flowGraph, nodes: flowGraph.nodes.map((node) => ({ ...node, label: terminalText(node.label) })) },
		records: {
			scopes: records.scopes,
			trustZones: records.trustZones.map((zone) => ({ ...zone, title: terminalText(zone.title) })),
			dataFlows: records.dataFlows.map((flow) => ({
				...flow,
				title: terminalText(flow.title),
				dataCategories: flow.dataCategories.map(terminalText),
			})),
		},
	};
}

function modelRows(
	workspace: ThreatModelWorkspace,
	context: ScopeContext,
	view: View,
	liveRanks: ReadonlyMap<string, LiveMitigationRank> | null | undefined,
	posture?: ReadonlyMap<string, RecordPostureSummary>,
	evidenceFreshness?: ReadonlyMap<string, WorkspaceEvidenceFreshness>,
): InspectorRow[] {
	const { scope } = context;
	const { records } = workspace;
	switch (view) {
		case "Triage":
			return triageRows(workspace, context, liveRanks, posture, evidenceFreshness);
		case "Scopes": {
			const localObjectives = new Set(scope.objectiveIds);
			return [
				modelRow("scope", scope, `Scope: ${terminalText(scope.title)}`, terminalText(scope.description), "S1"),
				...context.children.map((child) => ({
					...modelRow(
						"scope",
						child,
						`Child scope: ${terminalText(child.title)}`,
						terminalText(child.description),
						"S1",
					),
					childScopeId: child.id,
				})),
				...context.objectives.map((objective) =>
					modelRow(
						"objective",
						objective,
						`${localObjectives.has(objective.id) ? "Objective" : "Inherited objective"}: ${terminalText(objective.title)}`,
						terminalText(objective.description),
						"S1",
					),
				),
			];
		}
		case "DFD": {
			const zones = new Map(context.trustZones.map(({ id, title }) => [id, terminalText(title)]));
			const boundary = new Set(context.boundaryFlows.map(({ id }) => id));
			return [
				...context.dataFlows.map((flow) => {
					const source = zones.get(flow.sourceZoneId) ?? "Unknown zone";
					const target = zones.get(flow.targetZoneId) ?? "Unknown zone";
					const category = flow.sourceZoneId !== flow.targetZoneId ? "Boundary" : "Flow";
					const data = flow.dataCategories.slice(0, 3).map(terminalText).join(", ") || "unknown";
					return {
						...modelRow(
							"data-flow",
							flow,
							`${category}${flow.flowEdgeIds.length ? "" : " · Unlinked"}: ${source} → ${target} · ${terminalText(flow.title)}`,
							`Data: ${data} · static graph references: ${flow.flowEdgeIds.length}`,
							"S2",
						),
						boundary: boundary.has(flow.id),
						unknown:
							flow.dataCategories.length === 0 ||
							flow.flowEdgeIds.length === 0 ||
							!zones.has(flow.sourceZoneId) ||
							!zones.has(flow.targetZoneId),
					};
				}),
				...context.trustZones.map((zone) => ({
					...modelRow(
						"trust-zone",
						zone,
						`${zone.scopeId === scope.id ? "Zone" : "Related zone"}${zone.flowNodeIds.length ? "" : " · Unlinked"}: ${terminalText(zone.title)}`,
						`Trust assumptions: ${zone.trustAssumptions.slice(0, 3).map(terminalText).join("; ") || "unknown"}`,
						"S2",
					),
					unknown: zone.trustAssumptions.length === 0,
				})),
			];
		}
		case "Scenarios": {
			const scenarios = records.scenarios.filter(({ scopeId }) => scopeId === scope.id);
			const boundary = new Set(context.boundaryFlows.map(({ id }) => id));
			const controls = new Map<string, typeof records.controlObservations>();
			for (const control of records.controlObservations) {
				const group = controls.get(control.scenarioId) ?? [];
				group.push(control);
				controls.set(control.scenarioId, group);
			}
			return scenarios.flatMap((scenario) => [
				{
					...modelRow(
						"scenario",
						scenario,
						`Scenario: ${terminalText(scenario.title)}`,
						terminalText(scenario.concern),
						"S3",
					),
					boundary: scenario.dataFlowIds.some((id) => boundary.has(id)),
				},
				...(controls.get(scenario.id) ?? []).map((control) => ({
					...modelRow(
						"control-observation",
						control,
						`  Control [${control.state}]: ${terminalText(control.control)}`,
						`${terminalText(scenario.title)} · ${terminalText(control.rationale)}`,
						"S4",
					),
					unknown: control.state === "unknown",
				})),
			]);
		}
		case "Mitigations": {
			const scenarios = new Map(
				records.scenarios.filter(({ scopeId }) => scopeId === scope.id).map((scenario) => [scenario.id, scenario]),
			);
			const mitigations = records.mitigationPriorities.flatMap<{
				priority: MitigationPriority["priority"];
				row: InspectorRow;
			}>((mitigation) => {
				const scenario = scenarios.get(mitigation.scenarioId);
				if (!scenario) return [];
				const live = liveRanks?.get(mitigation.id);
				const current = live?.mitigation ?? mitigation;
				let rankLabel = "Recorded ";
				let rankDetail = `Recorded priority: ${mitigation.priority}`;
				if (live) {
					const projection = `Model projection: ${live.projectedPriority}`;
					if (live.held) {
						rankLabel = "Held ";
						rankDetail = `Held: linked evidence stale/unavailable · ${projection}`;
					} else if (live.appliedOverride) {
						rankLabel = "";
						rankDetail = `Confirmed rank: ${current.priority} · ${projection}`;
					} else {
						rankLabel = "";
						rankDetail = `${projection} · ${rankDetail}`;
					}
					if (live.unverified) rankDetail += " · linked evidence unverified";
				} else if (liveRanks === null) {
					rankLabel = "Unverified ";
					rankDetail = `Live rank unavailable · ${rankDetail}`;
				}
				return [
					{
						priority: liveRanks === null ? "unranked" : current.priority,
						row: {
							...modelRow(
								"mitigation-priority",
								mitigation,
								`${rankLabel}[${current.priority}] ${terminalText(mitigation.recommendation)}`,
								`${terminalText(scenario.title)} · ${terminalText(current.rationale)}`,
								"S6",
							),
							rankDetail,
							now: current.priority === "now" && (liveRanks === undefined || (live !== undefined && !live.held)),
							unknown: current.priority === "unranked" || liveRanks === null,
							confirmed: live?.appliedOverride,
							openContestCount: live?.openContestIds.length,
						},
					},
				];
			});
			mitigations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority]);
			return [
				...mitigations.map(({ row }) => row),
				...records.impactAssessments
					.filter(({ scenarioId }) => scenarios.has(scenarioId))
					.map((impact) => ({
						...modelRow(
							"impact-assessment",
							impact,
							`Impact [${impact.level}]: ${terminalText(scenarios.get(impact.scenarioId)?.title ?? "Unknown scenario")}`,
							terminalText(impact.consequence),
							"S5",
						),
						unknown: impact.level === "unknown",
						highImpact: impact.level === "high",
					})),
			];
		}
		case "Decisions": {
			const resolveTarget = createTargetResolver(records);
			const targetHeading = (target: ModelRecordRef) => {
				const { title } = resolveTarget(target, scope.id);
				return title ? `${terminalText(title)} (${target.kind})` : `${target.kind} ${terminalText(target.id)}`;
			};
			return [
				...records.contests
					.filter(({ scopeId }) => scopeId === scope.id)
					.map(({ id, target, raisedBy, concern, evidenceIds }) => ({
						contestId: id,
						ref: target,
						label: `Contest: ${targetHeading(target)}`,
						detail: `${terminalText(raisedBy)} · ${terminalText(concern)}`,
						evidenceIds,
					})),
				...records.decisions
					.filter(({ scopeId }) => scopeId === scope.id)
					.map(({ id, target, outcome, decidedBy, rationale, evidenceIds }) => ({
						decisionId: id,
						ref: target,
						label: `Decision [${outcome}]: ${targetHeading(target)}`,
						detail: `${terminalText(decidedBy)} · ${terminalText(rationale)}`,
						evidenceIds,
					})),
			];
		}
	}
}

function isUnknown(row: InspectorRow): boolean {
	return row.unknown === true || row.evidenceIds?.length === 0;
}

function hasStaleEvidence(
	row: InspectorRow,
	evidenceFreshness: ReadonlyMap<string, WorkspaceEvidenceFreshness> | undefined,
): boolean {
	return row.evidenceIds?.some((id) => evidenceFreshness?.get(id) === "stale") === true;
}

function recordPosture(
	row: InspectorRow,
	posture: ReadonlyMap<string, RecordPostureSummary> | undefined,
): RecordPostureSummary | undefined {
	return row.ref && posture?.get(`${row.ref.kind}:${row.ref.id}`);
}

// A live mitigation rank carries its own open contests; other records use the scope's review posture.
function openContestCount(row: InspectorRow, posture: ReadonlyMap<string, RecordPostureSummary> | undefined): number {
	return row.openContestCount ?? recordPosture(row, posture)?.openContestCount ?? 0;
}

// Each filter binding cycles its own list; switching lists starts at that list's first filter.
function nextFacet(cycle: readonly Facet[], current: Facet): Facet {
	const index = cycle.indexOf(current);
	return cycle[index < 0 ? 1 : (index + 1) % cycle.length];
}

function triageRows(
	workspace: ThreatModelWorkspace,
	context: ScopeContext,
	liveRanks: ReadonlyMap<string, LiveMitigationRank> | null | undefined,
	posture?: ReadonlyMap<string, RecordPostureSummary>,
	evidenceFreshness?: ReadonlyMap<string, WorkspaceEvidenceFreshness>,
): InspectorRow[] {
	const scopes = modelRows(workspace, context, "Scopes", liveRanks);
	const scenarios = modelRows(workspace, context, "Scenarios", liveRanks);
	const mitigations = modelRows(workspace, context, "Mitigations", liveRanks);
	const flows = modelRows(workspace, context, "DFD", liveRanks);
	const isStale = (row: InspectorRow) => hasStaleEvidence(row, evidenceFreshness);
	const seen = new Set<string>();
	const result: InspectorRow[] = [];
	const push = (rows: readonly InspectorRow[], triageGroup: TriageGroup) => {
		for (const row of rows) {
			const key = row.ref ? `${row.ref.kind}:${row.ref.id}` : undefined;
			if (key) {
				if (seen.has(key)) continue;
				seen.add(key);
			}
			result.push({ ...row, triageGroup });
		}
	};
	const actions = mitigations.filter((row) => row.ref?.kind === "mitigation-priority");
	push(
		actions.filter((row) => row.now),
		"Action",
	);
	push(
		[
			...mitigations.filter((row) => row.highImpact),
			...scenarios.filter((row) => row.ref?.kind === "scenario"),
			...flows.filter((row) => row.boundary),
		],
		"Risk",
	);
	push(
		[
			...[...scenarios, ...flows].filter((row) => row.ref?.kind !== "scenario" && (isUnknown(row) || isStale(row))),
			...mitigations.filter(
				(row) => row.ref?.kind === "impact-assessment" && !row.highImpact && (isUnknown(row) || isStale(row)),
			),
			...scopes.filter((row) => isStale(row)),
		],
		"Unknown",
	);
	push(
		[...scopes, ...flows, ...scenarios, ...mitigations].filter((row) => openContestCount(row, posture) > 0),
		"Action",
	);
	push(
		actions.filter((row) => !row.now),
		"Action",
	);
	return result;
}

class ThreatModelInspector implements Component {
	readonly capturesViewportInput = true;
	private readonly tui: TUI;
	private readonly theme: Theme;
	private readonly border: DynamicBorder;
	private readonly keys: KeybindingsManager;
	private readonly done: (result: InspectorResult) => void;
	private readonly workspace: ThreatModelWorkspace;
	private readonly resolveTarget: TargetResolver;
	private readonly evidence;
	private readonly evidenceFreshness;
	private readonly queryContext: WorkspaceQueryContext;
	private liveRanks?: ReadonlyMap<string, LiveMitigationRank> | null;
	private posture?: ReadonlyMap<string, RecordPostureSummary>;
	private coverage?: ScopeCoverageSummary;
	private context: ScopeContext;
	private focus: UIFocus;
	private rows: InspectorRow[] = [];
	private unfilteredRows: InspectorRow[] = [];
	private openContestIds?: ReadonlySet<string>;
	// The inspector's workspace never changes, so confirmed-edit decisions are found once, when first needed.
	private readonly overrideDecisionIds = lazily(() => listRecordedOverrideDecisionIds(this.workspace));
	private view: View;
	private facet: Facet = "All";
	private search = "";
	private searchInput?: Input;
	private unfilteredFocus?: RowIdentity;
	private helpVisible = false;
	private finished = false;
	private diagramMode: DiagramMode;
	private diagramFlowIds: ReadonlySet<string> = new Set();
	private diagramModel?: ReturnType<typeof diagramModel>;
	private contextual?: { key: string; result: TerminalDfdView };
	private selection = 0;
	private detailVisible = false;
	private pageSize = 1;
	private notice?: string;

	constructor(
		workspace: ThreatModelWorkspace,
		queryContext: WorkspaceQueryContext,
		tui: TUI,
		theme: Theme,
		keys: KeybindingsManager,
		done: (result: InspectorResult) => void,
		resume?: InspectorResumeState,
		notice?: string,
	) {
		this.tui = tui;
		this.theme = theme;
		this.border = new DynamicBorder((text) => theme.fg("borderMuted", text));
		this.keys = keys;
		this.done = done;
		this.focus = resolveThreatModelFocus(workspace);
		this.workspace = workspace;
		this.resolveTarget = createTargetResolver(this.workspace.records);
		sizeTerminalTextCache(this.workspace);
		this.evidence = new Map(this.workspace.records.evidence.map((item) => [item.id, item]));
		this.queryContext = queryContext;
		this.notice = notice;
		this.evidenceFreshness = new Map(
			(queryContext.evidenceFreshness ?? []).map(({ evidenceId, status }) => [evidenceId, status]),
		);
		if (resume && !workspace.records.scopes.some(({ id }) => id === resume?.scopeId)) {
			this.notice ??= "Previous selection is no longer available.";
			resume = undefined;
		}
		this.context = getScopeContext(this.workspace, resume?.scopeId ?? this.focus.scopeId);
		this.view = this.focus.stage === "S1" && !this.focus.record ? "Triage" : stageViews[this.focus.stage];
		this.diagramMode = this.defaultDiagramMode();
		this.refreshScopeSummaries();
		if (resume) this.restore(resume);
		else this.refreshRows();
	}

	private returnState(): InspectorResumeState {
		return {
			scopeId: this.context.scope.id,
			view: this.view,
			selection: rowIdentity(this.rows[this.selection]),
			focus: this.focus,
			unfilteredFocus: this.unfilteredFocus,
			facet: this.facet,
			search: this.search,
			detailVisible: this.detailVisible,
			diagramMode: this.diagramMode,
		};
	}

	private restore(state: InspectorResumeState): void {
		this.view = state.view;
		this.facet = state.facet;
		this.search = state.search;
		this.diagramMode = state.diagramMode;
		// Recompute rows from the current workspace; old indexes can now point at a different record.
		this.setFocus(state.scopeId, state.focus.stage);
		this.refreshRows(state.selection);
		const identity = rowIdentity(this.rows[this.selection]);
		if (state.selection?.kind !== identity?.kind || state.selection?.id !== identity?.id) {
			if (state.selection) this.notice ??= "Previous selection is no longer visible in this view.";
			return;
		}
		if (!state.focus.record) this.setFocus(state.scopeId, state.focus.stage);
		this.unfilteredFocus = state.unfilteredFocus;
		this.detailVisible = state.detailVisible;
	}

	private finish(result: InspectorResult): void {
		if (this.finished) return;
		this.finished = true;
		this.done(result);
	}

	private searchPrompt(): string {
		return `Search (${this.bindingText("tui.select.confirm") || this.bindingText("tui.input.submit")} applies; ! excludes): `;
	}

	invalidate(): void {
		this.contextual = undefined;
	}

	handleInput(data: string): void {
		if (this.finished) return;
		const hadNotice = this.notice !== undefined;
		this.notice = undefined;
		const row = this.rows[this.selection];
		const parent = this.context.scope.parentId;
		const matches = (binding: Keybinding) => this.keys.matches(data, binding);
		const cancel = matches("tui.select.cancel");
		if (this.searchInput) {
			if (cancel) {
				this.searchInput = undefined;
			} else if (matches("tui.select.confirm") || matches("tui.input.submit")) {
				this.rememberUnfilteredFocus();
				this.search = this.searchInput.getValue().trim();
				this.searchInput = undefined;
				this.reapplyFilters();
			} else {
				editQuery(this.searchInput, data);
			}
			this.tui.requestRender();
			return;
		}
		if (this.helpVisible) {
			if (cancel || matches("app.threatModel.help") || matches("app.threatModel.back")) {
				this.helpVisible = false;
				this.tui.requestRender();
			} else if (hadNotice) {
				this.tui.requestRender();
			}
			return;
		}
		const previousView = matches("app.threatModel.prevView");
		const nextView = matches("app.threatModel.nextView");
		const directView = viewOrder.find((view) => matches(views[view].binding));
		const review = reviewBindings.find(([binding]) => matches(binding))?.[1];
		if (cancel) {
			if (!this.dismissLocalMode()) {
				this.finish({ focus: this.focus });
				return;
			}
		} else if (matches("app.threatModel.back")) {
			if (!this.dismissLocalMode()) {
				if (parent) this.openScope(parent, { kind: "scope", id: this.focus.scopeId });
				else this.openView("Scopes");
			}
		} else if (directView || previousView || nextView) {
			const index = viewOrder.indexOf(this.view);
			this.openView(
				directView ?? viewOrder[(index + (previousView ? -1 : 1) + viewOrder.length) % viewOrder.length],
			);
		} else if (matches("app.threatModel.help")) {
			this.helpVisible = true;
		} else if (matches("app.threatModel.search")) {
			const input = new Input({ prompt: this.searchPrompt() });
			if (this.search) {
				const clean = this.search.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
				input.handleInput(`\x1b[200~${clean}\x1b[201~`);
				if (input.getValue() !== clean) input.setValue(clean);
			}
			this.searchInput = input;
		} else if (matches("app.threatModel.facet") || matches("app.threatModel.reviewFilter")) {
			this.rememberUnfilteredFocus();
			this.facet = nextFacet(matches("app.threatModel.facet") ? facets : reviewFacets, this.facet);
			this.reapplyFilters();
		} else if (matches("app.threatModel.clearFacet")) {
			if (this.facet !== "All") {
				this.facet = "All";
				this.reapplyFilters();
			}
		} else if (this.view === "DFD" && matches("app.threatModel.mode")) {
			this.changeDiagramMode(diagramModes[(diagramModes.indexOf(this.diagramMode) + 1) % diagramModes.length]);
		} else if (row?.ref && matches("app.threatModel.ask")) {
			const focus: UIFocus = { ...this.focus, stage: row.stage ?? views[this.view].stage, record: row.ref };
			this.finish({
				focus: this.focus,
				action: { kind: "ask", state: this.returnState(), focus },
			});
			return;
		} else if (matches("app.threatModel.exportHtml")) {
			this.finish({
				focus: this.focus,
				action: { kind: "export-html", state: this.returnState() },
			});
			return;
		} else if (row?.ref && matches("app.threatModel.contest")) {
			this.setFocus(this.focus.scopeId, row.stage ?? views[this.view].stage, row.ref);
			this.finish({
				focus: this.focus,
				action: { kind: "contest", target: row.ref, state: this.returnState() },
			});
			return;
		} else if (row?.ref && review) {
			this.setFocus(this.focus.scopeId, row.stage ?? views[this.view].stage, row.ref);
			this.finish({
				focus: this.focus,
				action: { kind: "review", review, target: row.ref, state: this.returnState() },
			});
			return;
		} else if (row && matches("app.threatModel.resolveContest")) {
			const contestId = this.openContestOf(row);
			if (contestId === undefined) {
				this.notice = "The selected item has no open contest.";
			} else {
				this.finish({ focus: this.focus, action: { kind: "resolve", contestId, state: this.returnState() } });
				return;
			}
		} else if (matches("app.threatModel.regenerate")) {
			this.finish({ focus: this.focus, action: { kind: "regenerate", state: this.returnState() } });
			return;
		} else if (parent && (matches("tui.editor.cursorLeft") || matches("app.tree.foldOrUp"))) {
			this.openScope(parent, { kind: "scope", id: this.focus.scopeId });
		} else if (this.view === "Triage" && row?.ref && row.stage && matches("tui.editor.cursorRight")) {
			this.openRecord(this.focus.scopeId, stageViews[row.stage], row.ref);
			this.detailVisible = true;
		} else if (this.view === "Decisions" && row?.ref && matches("tui.editor.cursorRight")) {
			const target = this.resolveTarget(row.ref, this.focus.scopeId);
			if (target.view && this.workspace.records.scopes.some(({ id }) => id === target.scopeId)) {
				this.openRecord(target.scopeId, target.view, row.ref);
				this.detailVisible = true;
			}
		} else if (row?.childScopeId && (matches("app.tree.unfoldOrDown") || matches("tui.editor.cursorRight"))) {
			this.openScope(row.childScopeId);
		} else if (matches("tui.select.up") || matches("app.threatModel.rowUp")) {
			this.select(this.selection - 1);
		} else if (matches("tui.select.down") || matches("app.threatModel.rowDown")) {
			this.select(this.selection + 1);
		} else if (matches("tui.select.pageUp")) {
			this.select(this.selection - this.pageSize);
		} else if (matches("tui.select.pageDown")) {
			this.select(this.selection + this.pageSize);
		} else if (row && matches("tui.select.confirm")) {
			if (!row.childScopeId) {
				this.detailVisible = !this.detailVisible;
			} else {
				this.finish({ focus: this.focus, action: { kind: "drill", scopeId: row.childScopeId } });
				return;
			}
		} else {
			if (hadNotice) this.tui.requestRender();
			return;
		}
		if (!this.finished) this.tui.requestRender();
	}

	private dismissLocalMode(): boolean {
		if (this.detailVisible) {
			this.detailVisible = false;
		} else if (this.search || this.facet !== "All") {
			this.search = "";
			this.facet = "All";
			this.applyFilters(this.unfilteredFocus);
		} else if (this.view === "DFD" && this.diagramMode !== this.defaultDiagramMode()) {
			this.changeDiagramMode(this.defaultDiagramMode());
		} else {
			return false;
		}
		return true;
	}

	render(width: number): readonly string[] {
		const bounds = Math.max(1, this.tui.terminal.rows - 4);
		if (this.helpVisible) return fitLines(this.helpLines(width, bounds), width);
		const row = this.rows[this.selection];
		if (this.view === "Triage") return this.triageLines(row, width, bounds);
		const diagramView = this.view === "DFD";
		const header = this.headerLines(width, Math.max(0, bounds - (diagramView ? 4 : 3)));
		const footerRoom = Number(bounds >= (diagramView ? 3 : 2));
		const room = bounds - header.length - footerRoom;
		const detailBudget = Math.min(this.detailVisible ? 7 : 1, room - (diagramView ? 2 : 1));
		const details =
			row && detailBudget > 0
				? (this.detailVisible
						? this.detailLines(row, width)
						: [this.theme.fg("muted", row.rankDetail ?? row.detail ?? "")]
					).slice(0, detailBudget)
				: [];
		const listRoom = room - details.length;
		// Keep records navigable beside the diagram; on short screens the list takes priority.
		const diagramBudget = listRoom - Math.min(3, Math.max(1, this.rows.length));
		if (this.view === "DFD" && diagramBudget <= 0) this.contextual = undefined;
		const diagram = this.view === "DFD" && diagramBudget > 0 ? this.contextualLines(row, width, diagramBudget) : [];
		this.pageSize = Math.max(1, Math.min(10, listRoom - diagram.length));
		const body = this.pageLines();
		if (!body.length) {
			const empty =
				this.search || this.facet !== "All"
					? "No matching records in this view."
					: this.view === "DFD"
						? "No flow or zone records in this scope."
						: "No records in this view yet.";
			body.push(this.theme.fg("muted", empty));
		}
		const hint = footerRoom ? this.hintLine(row, width) : "";
		return fitLines([...header, ...diagram, ...body, ...details, ...(hint ? [hint] : [])], width);
	}

	/** Render the page of rows around the selection that fits the current page size. */
	private pageLines(): string[] {
		const start = Math.max(
			0,
			Math.min(this.selection - Math.floor(this.pageSize / 2), this.rows.length - this.pageSize),
		);
		return this.rows
			.slice(start, start + this.pageSize)
			.map((entry, index) => this.rowLine(entry, start + index === this.selection));
	}

	private rowLine(entry: InspectorRow, selected: boolean): string {
		const contested = this.view !== "Decisions" && openContestCount(entry, this.posture) > 0;
		const markers = `${entry.confirmed ? "✓ " : ""}${contested ? "Contested · " : ""}`;
		const label = entry.triageGroup ? `${entry.triageGroup} · ${entry.label.trimStart()}` : entry.label;
		return this.theme.fg(selected ? "accent" : "text", `${selected ? "→ " : "  "}${markers}${label}`);
	}

	private triageLines(row: InspectorRow | undefined, width: number, bounds: number): string[] {
		const wide = width >= wideTriageWidth;
		const header = this.headerLines(width, Math.max(0, bounds - 4));
		const hint = bounds >= 3 ? this.hintLine(row, width) : "";
		const room = Math.max(1, bounds - header.length - Number(Boolean(hint)));
		const counts: Record<TriageGroup, number> = { Risk: 0, Unknown: 0, Action: 0 };
		let unreviewed = 0;
		for (const row of this.rows) {
			if (row.triageGroup) counts[row.triageGroup]++;
			const status = this.reviewStatus(row);
			if (status && needsReview.has(status)) unreviewed++;
		}
		const groups = triageGroups.map((group) => `${group}: ${counts[group]}`);
		const summary = this.theme.fg(
			"muted",
			[...groups, this.posture ? `Needs review: ${unreviewed}` : "Review summary unavailable"].join("   "),
		);
		const showSummary = room >= 3;
		const bodyRoom = room - Number(showSummary);
		const listWidth = wide ? Math.floor(width * 0.56) : width;
		const detailWidth = wide ? width - listWidth - 3 : width;
		const details = row ? this.triageDetailLines(row, detailWidth) : [];
		const minListRows = Math.min(3, Math.max(1, this.rows.length));
		const maxStackedDetail = this.detailVisible
			? Math.min(7, Math.max(0, bodyRoom - minListRows))
			: Math.min(3, Math.floor(bodyRoom / 2));
		const detailRoom = Math.max(0, Math.min(details.length, wide ? bodyRoom : maxStackedDetail));
		this.pageSize = Math.max(1, Math.min(14, wide ? bodyRoom : bodyRoom - detailRoom));
		const list = this.pageLines();
		if (!list.length) {
			list.push(
				this.theme.fg(
					"muted",
					this.search || this.facet !== "All"
						? "No matching triage records."
						: "No triage records in this scope yet.",
				),
			);
		}
		const displayedDetails = details.slice(0, detailRoom);
		const body = wide
			? Array.from({ length: Math.max(list.length, displayedDetails.length) }, (_, index) => {
					const left = truncateToWidth(list[index] ?? "", listWidth);
					const spacer = " ".repeat(listWidth - visibleWidth(left));
					return `${left}${spacer}${this.theme.fg("borderMuted", " │ ")}${displayedDetails[index] ?? ""}`;
				})
			: [...list, ...displayedDetails];
		return fitLines(
			[...header, ...(showSummary ? [summary] : []), ...body, ...(hint ? [hint] : [])].slice(0, bounds),
			width,
		);
	}

	private triageDetailLines(row: InspectorRow, width: number): string[] {
		if (this.detailVisible) return this.detailLines(row, width);
		return [
			this.theme.fg("muted", `${row.triageGroup ?? "Record"} · ${this.reviewLabel(row)}`),
			...wrapTextWithAnsi(row.rankDetail ?? row.detail ?? "", width)
				.slice(0, 2)
				.map((line) => this.theme.fg("muted", line)),
		];
	}

	private headerLines(width: number, room: number): string[] {
		const { theme } = this;
		const diagram =
			this.view === "DFD" ? ` · ${this.diagramMode === "Zones" ? "Level 1 · Zones" : "Level 2 · Scope"}` : "";
		const title = theme.fg("accent", theme.bold(`Threat model · ${this.view}${diagram}`));
		const crumbs = this.context.breadcrumbs;
		const trail = crumbs.length > 3 ? [crumbs[0], undefined, ...crumbs.slice(-2)] : crumbs;
		const names = trail.map((scope) => (scope ? terminalText(scope.title) : "…"));
		const path = names.join(" › ");
		const crumbWidth = Math.max(1, Math.floor((width - 3 * (names.length - 1)) / names.length));
		const fittedPath =
			visibleWidth(path) > width ? names.map((name) => truncateToWidth(name, crumbWidth, "…")).join(" › ") : path;
		const tabs = viewOrder
			.map((view) => {
				const key = this.bindingText(views[view].binding);
				const label = key ? `${key} ${view}` : view;
				return theme.fg(view === this.view ? "accent" : "dim", view === this.view ? `[${label}]` : label);
			})
			.join("  ");
		const alert = this.coverageAlert();
		const crumb = theme.fg("muted", fittedPath);
		const trailAndTabs = `${crumb}  ${tabs}`;
		const navigation = visibleWidth(trailAndTabs) <= width ? [trailAndTabs] : [crumb, tabs];
		const filter = this.searchInput
			? (() => {
					const query = this.searchInput.getValue();
					const safeQuery = terminalText(query);
					return query === safeQuery
						? this.searchInput.render(width)[0]
						: theme.fg("accent", `${this.searchPrompt()}${safeQuery}`);
				})()
			: [
					this.facet === "All" ? "" : `Filter: ${this.facet}${this.facetNotice()}`,
					this.search ? `Search: ${terminalText(this.search)}` : "",
				]
					.filter(Boolean)
					.join(" · ");
		const lines = [
			title,
			...(this.notice ? [theme.fg("muted", this.notice)] : []),
			...(filter ? [filter] : []),
			...navigation,
			...(alert ? [alert] : []),
		].slice(0, room);
		return lines.length < room ? [...this.border.render(width), ...lines] : lines;
	}

	private coverageAlert(): string {
		if (!this.coverage) return this.theme.fg("warning", "Coverage unavailable");
		const { pendingStages, evidenceCounts, unknownControlCount, warningCount } = this.coverage;
		const { stale, unavailable, unknown } = evidenceCounts;
		const openContests = this.openContestIds?.size ?? 0;
		const alerts = [
			pendingStages.length ? `Pending ${pendingStages.join(", ")}` : "",
			openContests ? `${openContests} open ${openContests === 1 ? "contest" : "contests"}` : "",
			stale ? `${stale} stale evidence` : "",
			unavailable ? `${unavailable} unavailable evidence` : "",
			unknown ? `${unknown} unverified evidence` : "",
			unknownControlCount ? `${unknownControlCount} unknown controls` : "",
			warningCount ? `${warningCount} project warnings` : "",
		].filter(Boolean);
		return alerts.length ? this.theme.fg("warning", alerts.join(" · ")) : "";
	}

	private bindingText(binding: Keybinding): string {
		return formatKeyText(this.keys.getKeys(binding)[0] ?? "");
	}

	private helpLines(width: number, bounds: number): string[] {
		const key = (...bindings: Keybinding[]) =>
			bindings
				.flatMap((binding) => this.keys.getKeys(binding))
				.map((value) => formatKeyText(value))
				.join(" / ");
		const line = (keys: string, description: string) => (keys ? `${keys}  ${description}` : "");
		return [
			this.theme.fg("accent", this.theme.bold("Threat model · keyboard help")),
			line(
				key("tui.select.cancel", "app.threatModel.help"),
				"Close help. Cancel dismisses local controls before exiting.",
			),
			viewOrder
				.map((view) => line(key(views[view].binding), view))
				.filter(Boolean)
				.join(" · "),
			line(key("app.threatModel.nextView", "app.threatModel.prevView"), "Next / previous view"),
			line(
				key(
					"app.threatModel.rowDown",
					"app.threatModel.rowUp",
					"tui.select.down",
					"tui.select.up",
					"tui.select.pageDown",
					"tui.select.pageUp",
				),
				"Move selection / page",
			),
			line(key("tui.select.confirm", "app.threatModel.back"), "Details or drill / back to parent or overview"),
			line(key("tui.editor.cursorRight"), "From Triage or Decisions, open selected record in context."),
			line(key("app.threatModel.ask"), "Draft a chat question for the selected record (does not send)."),
			line(key("app.threatModel.exportHtml"), "Export HTML privately."),
			line(key("app.threatModel.search"), "Search visible records; !term excludes a match. Submit to apply."),
			line(
				key("app.threatModel.facet", "app.threatModel.clearFacet"),
				"Cycle Boundary, Now, Unknown, Contested, Stale / clear facet",
			),
			line(key("app.threatModel.mode"), "DFD: Zones, Scope"),
			line(
				key("app.threatModel.contest", "app.threatModel.regenerate"),
				"Contest selected record / regenerate live draft",
			),
			line(
				key(
					"app.threatModel.accept",
					"app.threatModel.reject",
					"app.threatModel.defer",
					"app.threatModel.requestRevision",
				),
				"Accept / reject / defer selected record / request a revision. Recorded under your name.",
			),
			line(key("app.threatModel.resolveContest"), "Resolve the selected open contest: uphold or dismiss."),
			line(
				key("app.threatModel.reviewFilter"),
				"Cycle Needs review, Draft, Revision requested, Accepted, Rejected, Deferred, Edited",
			),
			"Boundary and contest use model records; a Now rank is not a verified finding.",
			"Unknown includes model gaps; Stale uses only host-checked evidence.",
		]
			.filter(Boolean)
			.flatMap((text) => wrapTextWithAnsi(text, width))
			.slice(0, bounds);
	}

	private hintLine(row: InspectorRow | undefined, width: number): string {
		const hint = (binding: Keybinding, label: string) => {
			const key = this.bindingText(binding);
			return key ? `${key} ${label}` : "";
		};
		const confirm = row?.childScopeId ? "drill" : this.detailVisible ? "hide details" : "details";
		const hasLocalMode =
			this.detailVisible ||
			Boolean(this.searchInput) ||
			Boolean(this.search) ||
			this.facet !== "All" ||
			(this.view === "DFD" && this.diagramMode !== this.defaultDiagramMode());
		const tabs = [this.bindingText("app.threatModel.nextView"), this.bindingText("app.threatModel.prevView")].filter(
			Boolean,
		);
		const filters = [
			hint("app.threatModel.search", "search"),
			hint("app.threatModel.facet", "filter"),
			hint("app.threatModel.reviewFilter", "review filter"),
		];
		const decide = reviewBindings.map(([binding]) => this.bindingText(binding)).filter(Boolean);
		const review = [
			row?.ref ? hint("app.threatModel.contest", "contest") : "",
			row?.ref && decide.length ? `${decide.join("/")} review` : "",
			row && this.openContestOf(row) !== undefined ? hint("app.threatModel.resolveContest", "resolve") : "",
			hint("app.threatModel.regenerate", "regenerate"),
		];
		const canOpenRecord =
			(this.view === "Triage" && Boolean(row?.ref && row.stage)) ||
			(this.view === "Decisions" && Boolean(row?.ref && this.resolveTarget(row.ref, this.focus.scopeId).view));
		// Place controls for the current view first when the footer has limited room.
		const hints = [
			hint("tui.select.cancel", hasLocalMode ? "dismiss" : "close"),
			hint("app.threatModel.help", "help"),
			...(this.view === "DFD" ? [hint("app.threatModel.mode", "mode"), ...filters] : []),
			...(this.view === "Scopes" ? review : []),
			tabs.length ? `${tabs.join("/")} views` : "",
			...(this.view !== "Scopes" ? review : []),
			...(this.view !== "DFD" ? filters : []),
			row ? hint("tui.select.confirm", confirm) : "",
			canOpenRecord ? hint("tui.editor.cursorRight", "open record") : "",
			this.context.scope.parentId ? hint("app.threatModel.back", "parent") : "",
			row?.childScopeId ? hint("tui.editor.cursorRight", "browse child") : "",
			row?.ref ? hint("app.threatModel.ask", "ask in Chat") : "",
			hint("app.threatModel.exportHtml", "export HTML"),
		];
		let line = "";
		for (const text of hints) {
			if (!text) continue;
			const next = line ? `${line} · ${text}` : text;
			if (visibleWidth(next) <= width) line = next;
		}
		return this.theme.fg("dim", line);
	}

	private defaultDiagramMode(): DiagramMode {
		return this.context.scope.parentId ? "Scope" : "Zones";
	}

	private changeDiagramMode(mode: DiagramMode): void {
		this.diagramMode = mode;
		this.contextual = undefined;
		this.detailVisible = false;
	}

	private contextualLines(row: InspectorRow | undefined, width: number, room: number): string[] {
		const muted = (text: string) => this.theme.fg("muted", text);
		const mode = this.diagramMode;
		const selectedId = row?.ref?.kind === "data-flow" ? row.ref.id : undefined;
		const key = JSON.stringify([mode, width, room, selectedId]);
		if (this.contextual?.key !== key) {
			const renderer = mode === "Zones" ? renderLevel1ZoneDfd : renderLevel2ScopeDfd;
			try {
				this.diagramModel ??= diagramModel(this.workspace);
				const { graph, records } = this.diagramModel;
				const result = renderer(graph, records, {
					scopeId: this.context.scope.id,
					width,
					height: Math.max(1, room - 1),
					selectedId,
					flowIds: this.diagramFlowIds,
				});
				this.contextual = { key, result };
			} catch {
				this.contextual = undefined;
				return [muted("DFD unavailable · see records below")];
			}
		}
		const { lines, selectedId: drawnId, overflowSummary } = this.contextual.result;
		const selectionOutside = selectedId !== undefined && drawnId !== selectedId;
		// The renderer normally includes its own summary, but a one-row viewport may clip it off.
		const hasOverflowLine = lines.some((line) => overflowSummary?.startsWith(line.replace(/\.\.\.$/u, "")));
		const note = [
			!hasOverflowLine ? overflowSummary : undefined,
			selectionOutside ? "Selected flow not shown" : undefined,
		]
			.filter(Boolean)
			.join(" · ");
		return [...lines.slice(0, room - Number(Boolean(note))).map(muted), ...(note ? [muted(note)] : [])];
	}

	private detailLines(row: InspectorRow, width: number): string[] {
		const firstId = row.evidenceIds?.[0];
		const first = firstId === undefined ? undefined : this.evidence.get(firstId);
		const extra = (row.evidenceIds?.length ?? 0) - 1;
		const lastCheck = first ? `; last check: ${this.evidenceFreshness.get(first.id) ?? "unknown"}` : "";
		const evidenceText = first
			? `Evidence (${first.provenance.kind}${lastCheck}${extra > 0 ? `; +${extra}` : ""}): ${terminalText(first.summary)}`
			: row.ref
				? "Evidence: none recorded"
				: "";
		const detail = row.ref ? `${row.ref.kind} ${terminalText(row.ref.id)} · ${row.detail ?? ""}` : (row.detail ?? "");
		const posture = this.view !== "Decisions" ? recordPosture(row, this.posture) : undefined;
		const review = posture?.latestContest
			? `Open contest: ${terminalText(posture.latestContest.raisedBy)} · ${terminalText(posture.latestContest.concern)}`
			: posture?.latestDecision
				? `Decision [${posture.latestDecision.outcome}]: ${terminalText(posture.latestDecision.decidedBy)} · ${terminalText(posture.latestDecision.rationale)}`
				: this.view !== "Decisions" && row.ref && !this.posture
					? "Review summary unavailable"
					: "";
		return [row.rankDetail, review, detail, evidenceText]
			.flatMap((text) => (text ? wrapTextWithAnsi(text, Math.max(1, width)).slice(0, 2) : []))
			.map((line) => this.theme.fg("muted", line));
	}

	private select(index: number): void {
		if (!this.rows.length) return;
		const selection = Math.min(this.rows.length - 1, Math.max(0, index));
		if (selection === this.selection) return;
		this.selection = selection;
		this.detailVisible = false;
		const row = this.rows[this.selection];
		this.setFocus(this.focus.scopeId, row.stage ?? views[this.view].stage, row.ref);
		if (this.search || this.facet !== "All") this.unfilteredFocus = rowIdentity(row);
	}

	private setFocus(scopeId: string, stage: StageId, record?: ModelRecordRef): void {
		this.focus = { scopeId, stage, ...(record && { record }) };
	}

	private openView(view: View): void {
		if (view === this.view) return;
		this.view = view;
		this.setFocus(this.focus.scopeId, views[view].stage);
		this.resetViewControls();
		this.refreshRows();
	}

	private resetViewControls(): void {
		this.facet = "All";
		this.search = "";
		this.unfilteredFocus = undefined;
		this.diagramMode = this.defaultDiagramMode();
		this.contextual = undefined;
	}

	private openScope(scopeId: string, record?: ModelRecordRef): void {
		this.openRecord(scopeId, this.view, record);
	}

	private openRecord(scopeId: string, view: View, record?: ModelRecordRef): void {
		if (scopeId !== this.context.scope.id) {
			this.context = getScopeContext(this.workspace, scopeId);
			this.refreshScopeSummaries();
		}
		this.view = view;
		this.setFocus(scopeId, views[view].stage, record);
		this.resetViewControls();
		this.refreshRows();
	}

	private refreshScopeSummaries(): void {
		const scopeId = this.context.scope.id;
		this.posture = undefined;
		this.coverage = undefined;
		this.openContestIds = undefined;
		try {
			const { contests, decisions } = this.workspace.records;
			this.posture = summarizeRecordPosture(this.workspace.records, scopeId);
			this.openContestIds = new Set(
				summarizeContestReview(
					contests.filter((record) => record.scopeId === scopeId),
					decisions.filter((record) => record.scopeId === scopeId),
				).openContestIds,
			);
		} catch {
			// A query budget failure is not evidence of an uncontested scope.
		}
		try {
			this.coverage = summarizeScopeCoverage(this.workspace, scopeId, this.queryContext);
		} catch {
			// Leave coverage unavailable rather than substituting plausible zero counts.
		}
	}

	private readLiveRanks(): ReadonlyMap<string, LiveMitigationRank> | null {
		try {
			return new Map(
				projectLiveMitigationRanks(this.workspace.records, this.queryContext).map((rank) => [
					rank.mitigation.id,
					rank,
				]),
			);
		} catch {
			// Don't retry across views or compute an unbounded rank in the terminal.
			return null;
		}
	}

	private facetNotice(): string {
		if (this.facet === "Now" && (this.view === "Triage" || this.view === "Mitigations") && !this.liveRanks) {
			return " (live rank unavailable)";
		}
		if (this.facet === "Stale" && this.queryContext.evidenceFreshness === undefined) {
			return " (no live evidence check)";
		}
		if ((this.facet === "Contested" || reviewFacetNames.has(this.facet)) && !this.posture) {
			return " (review summary unavailable)";
		}
		return "";
	}

	private matchesFacet(row: InspectorRow): boolean {
		switch (this.facet) {
			case "All":
				return true;
			case "Boundary":
				return row.boundary === true;
			case "Now":
				return row.now === true;
			case "Unknown":
				return isUnknown(row);
			case "Contested":
				return this.view === "Decisions"
					? row.contestId !== undefined && this.openContestIds?.has(row.contestId) === true
					: openContestCount(row, this.posture) > 0;
			case "Stale":
				return hasStaleEvidence(row, this.evidenceFreshness);
			case "Needs review": {
				const status = this.reviewStatus(row);
				return status !== undefined && needsReview.has(status);
			}
			case "Draft":
			case "Revision requested":
			case "Accepted":
			case "Rejected":
			case "Deferred":
			case "Edited": {
				const status = this.reviewStatus(row);
				return status !== undefined && reviewLabels[status] === this.facet;
			}
		}
	}

	// Same rules as the exported report: an open contest comes first, then the latest decision.
	private reviewStatus(row: InspectorRow): ReviewStatus | undefined {
		if (!row.ref || !this.posture) return undefined;
		if (openContestCount(row, this.posture) > 0) return "contested";
		const decision = recordPosture(row, this.posture)?.latestDecision;
		switch (decision?.outcome) {
			case "accept":
				return "accepted";
			case "reject":
				return "rejected";
			case "defer":
				return "deferred";
			case "revise":
				return this.overrideDecisionIds().has(decision.id) ? "edited" : "revision-requested";
			case undefined:
				return "draft";
		}
	}

	private reviewLabel(row: InspectorRow): string {
		const status = this.reviewStatus(row);
		return status ? reviewLabels[status] : "Review summary unavailable";
	}

	/** The open contest the resolve binding acts on: the selected contest row, or the record's latest open contest. */
	private openContestOf(row: InspectorRow): string | undefined {
		if (this.view !== "Decisions") return recordPosture(row, this.posture)?.latestContest?.id;
		return row.contestId !== undefined && this.openContestIds?.has(row.contestId) ? row.contestId : undefined;
	}

	/** Re-filter after a search or facet change, restoring the unfiltered selection when no filter remains. */
	private reapplyFilters(): void {
		const currentIdentity = rowIdentity(this.rows[this.selection]) ?? this.focus.record;
		this.applyFilters(this.facet === "All" && !this.search ? this.unfilteredFocus : currentIdentity);
	}

	private rememberUnfilteredFocus(): void {
		if (this.facet === "All" && !this.search) {
			this.unfilteredFocus = rowIdentity(this.rows[this.selection]) ?? this.focus.record;
		}
	}

	private refreshRows(selection?: RowIdentity): void {
		if ((this.view === "Triage" || this.view === "Mitigations") && this.liveRanks === undefined) {
			this.liveRanks = this.readLiveRanks();
		}
		this.unfilteredRows = modelRows(
			this.workspace,
			this.context,
			this.view,
			this.liveRanks,
			this.posture,
			this.evidenceFreshness,
		);
		this.applyFilters(selection ?? this.focus.record);
	}

	private applyFilters(selected: RowIdentity | undefined): void {
		const exclude = this.search.startsWith("!");
		const term = (exclude ? this.search.slice(1) : this.search).trim().toLowerCase();
		const previousRow = this.rows[this.selection];
		this.rows = this.unfilteredRows.filter((row) => {
			if (!this.matchesFacet(row)) return false;
			if (!term) return true;
			const text = [
				row.label,
				row.detail,
				row.rankDetail,
				row.ref && terminalText(row.ref.id),
				row.contestId && terminalText(row.contestId),
				row.decisionId && terminalText(row.decisionId),
			]
				.join(" ")
				.toLowerCase();
			return text.includes(term) !== exclude;
		});
		this.diagramFlowIds = new Set(this.rows.flatMap(({ ref }) => (ref?.kind === "data-flow" ? [ref.id] : [])));
		this.contextual = undefined;
		this.detailVisible = false;
		const previousIdentity = rowIdentity(previousRow);
		const previousIndex =
			selected && previousIdentity?.kind === selected.kind && previousIdentity.id === selected.id
				? this.rows.indexOf(previousRow)
				: -1;
		const restored =
			selected && previousIndex < 0
				? this.rows.findIndex((row) => {
						const ref = selected.kind === "contest" || selected.kind === "decision" ? rowIdentity(row) : row.ref;
						return ref?.kind === selected.kind && ref.id === selected.id;
					})
				: previousIndex;
		this.selection = Math.max(0, restored);
		const row = this.rows[this.selection];
		// A highlight in a newly opened Triage is not an explicit canonical selection.
		if (this.view !== "Triage" || selected) {
			this.setFocus(this.focus.scopeId, row?.stage ?? views[this.view].stage, row?.ref);
		}
	}
}
