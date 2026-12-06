import {
	compileMermaidDfd,
	getScopeContext,
	type MermaidDfdShard,
	type MitigationPriority,
	type ModelRecordRef,
	projectLiveMitigationRanks,
	type RecordPostureSummary,
	renderEgoGraphDfd,
	renderLevel1ZoneDfd,
	renderLevel2ScopeDfd,
	type ScopeContext,
	type ScopeCoverageSummary,
	type StageId,
	sanitizeToolResult,
	summarizeContestReview,
	summarizeRecordPosture,
	summarizeScopeCoverage,
	type TerminalDfdView,
	type ThreatModelWorkspace,
	type UIFocus,
	type WorkspaceEvidenceFreshness,
	type WorkspaceQueryContext,
} from "@earendil-works/pi-threat-model";
import {
	type Component,
	Input,
	sliceByColumn,
	type TUI,
	truncateToWidth,
	visibleWidth,
	wrapTextWithAnsi,
} from "@earendil-works/pi-tui";
import type { ExtensionContext } from "../../core/extensions/types.ts";
import type { Keybinding, KeybindingsManager } from "../../core/keybindings.ts";
import { DynamicBorder } from "../../modes/interactive/components/dynamic-border.ts";
import { formatKeyText } from "../../modes/interactive/components/keybinding-hints.ts";
import { type RenderedMermaid, renderThemedMermaid } from "../../modes/interactive/components/mermaid.ts";
import type { Theme } from "../../modes/interactive/theme/theme.ts";
import { resolveThreatModelFocus } from "./compaction.ts";
import { buildJumpIndex, findJumpEntries, type JumpEntry } from "./fuzzy-jump.ts";

type InspectorAction =
	| { kind: "drill"; scopeId: string }
	| { kind: "contest"; target: ModelRecordRef; state?: InspectorResumeState }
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
type Facet = (typeof facets)[number];
const diagramModes = ["Zones", "Scope", "Ego", "Mermaid"] as const;
type DiagramMode = (typeof diagramModes)[number];
const maxSearchLength = 160;

/** Session-local coordinates and controls; never serialized with the model or chat. */
export interface InspectorResumeState {
	scopeId: string;
	snapshotId?: string;
	view: View;
	selection?: RowIdentity;
	focus: UIFocus;
	unfilteredFocus?: RowIdentity;
	facet: Facet;
	search: string;
	detailVisible: boolean;
	diagramMode: DiagramMode;
	egoComponentId?: string;
	shardIndex: number;
	pan: number;
	scroll: number;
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
const minDiagramWidth = 64;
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

// Queries are never rendered directly; reject terminal controls before using them in either input mode.
function editQuery(input: Input, data: string): boolean {
	const previous = input.getValue();
	input.handleInput(data);
	const value = input.getValue();
	if (value.length > maxSearchLength || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) {
		input.setValue(previous);
		return false;
	}
	return previous !== value;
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
	const { text: sanitized, nonce, truncated } = sanitizeToolResult(text, { maxBytes: 360 });
	const payload = sanitized.slice(`[UNTRUSTED DATA ${nonce}]\n`.length, -`\n[END UNTRUSTED DATA ${nonce}]`.length);
	const result =
		!payload && truncated
			? "[omitted: value exceeds display limit]"
			: payload.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ") + (truncated ? "…" : "");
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
			case "trust-zone": {
				const record = trustZones().get(target.id);
				return {
					title: record?.title,
					scopeId: record?.scopeId ?? fallbackScopeId,
					view: record ? "DFD" : undefined,
				};
			}
			case "data-flow": {
				const record = dataFlows().get(target.id);
				return {
					title: record?.title,
					scopeId: record?.scopeId ?? fallbackScopeId,
					view: record ? "DFD" : undefined,
				};
			}
			case "scenario": {
				const record = scenarios().get(target.id);
				return {
					title: record?.title,
					scopeId: record?.scopeId ?? fallbackScopeId,
					view: record ? "Scenarios" : undefined,
				};
			}
			case "control-observation": {
				const record = controls().get(target.id);
				const scenario = record ? scenarios().get(record.scenarioId) : undefined;
				return {
					title: record?.control,
					scopeId: scenario?.scopeId ?? fallbackScopeId,
					view: record && scenario ? "Scenarios" : undefined,
				};
			}
			case "impact-assessment": {
				const record = impacts().get(target.id);
				const scenario = record ? scenarios().get(record.scenarioId) : undefined;
				return {
					title: record ? `Impact [${record.level}]: ${scenario?.title ?? record.scenarioId}` : undefined,
					scopeId: scenario?.scopeId ?? fallbackScopeId,
					view: record && scenario ? "Mitigations" : undefined,
				};
			}
			case "mitigation-priority": {
				const record = mitigations().get(target.id);
				const scenario = record ? scenarios().get(record.scenarioId) : undefined;
				return {
					title: record?.recommendation,
					scopeId: scenario?.scopeId ?? fallbackScopeId,
					view: record && scenario ? "Mitigations" : undefined,
				};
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
	const isUnknown = (row: InspectorRow) => row.unknown || row.evidenceIds?.length === 0;
	const isStale = (row: InspectorRow) =>
		row.evidenceIds?.some((id) => evidenceFreshness?.get(id) === "stale") === true;
	const isContested = (row: InspectorRow) =>
		(row.openContestCount ?? (row.ref ? posture?.get(`${row.ref.kind}:${row.ref.id}`)?.openContestCount : 0) ?? 0) >
		0;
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
		[...scopes, ...flows, ...scenarios, ...mitigations].filter((row) => isContested(row)),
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
	private readonly savedSnapshotFocus: UIFocus | undefined;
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
	private view: View;
	private facet: Facet = "All";
	private search = "";
	private searchInput?: Input;
	private jumpIndex?: JumpEntry[];
	private jump?: { input: Input; entries: JumpEntry[]; selection: number; pageSize: number };
	private unfilteredFocus?: RowIdentity;
	private helpVisible = false;
	private finished = false;
	private diagramMode: DiagramMode;
	private egoComponentId?: string;
	private diagramFlowIds: ReadonlySet<string> = new Set();
	private diagramModel?: ReturnType<typeof diagramModel>;
	private contextual?: { key: string; result: TerminalDfdView };
	private selection = 0;
	private detailVisible = false;
	private pageSize = 1;
	private shards?: MermaidDfdShard[] | null;
	private shardIndex = 0;
	private readonly diagrams = new Map<string, RenderedMermaid | undefined>();
	private relatedShards: number[] = [];
	private pan = 0;
	private panLimit = 0;
	private panStep = 1;
	private scroll = 0;
	private scrollLimit = 0;
	private scrollStep = 1;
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
		const snapshot = workspace.snapshots.find(({ id }) => id === this.focus.snapshotId);
		this.savedSnapshotFocus = snapshot ? this.focus : undefined;
		this.workspace = snapshot ? { ...workspace, records: snapshot.records } : workspace;
		this.resolveTarget = createTargetResolver(this.workspace.records);
		sizeTerminalTextCache(this.workspace);
		this.evidence = new Map(this.workspace.records.evidence.map((item) => [item.id, item]));
		this.queryContext = queryContext;
		this.notice = notice;
		this.evidenceFreshness = new Map(
			(snapshot ? [] : (queryContext.evidenceFreshness ?? [])).map(({ evidenceId, status }) => [evidenceId, status]),
		);
		if (
			resume &&
			(resume.snapshotId !== snapshot?.id || !this.workspace.records.scopes.some(({ id }) => id === resume?.scopeId))
		) {
			this.notice ??= "Previous selection is no longer available.";
			resume = undefined;
		}
		this.context = getScopeContext(this.workspace, resume?.scopeId ?? this.focus.scopeId);
		this.view =
			!snapshot && this.focus.stage === "S1" && !this.focus.record ? "Triage" : stageViews[this.focus.stage];
		this.diagramMode = this.defaultDiagramMode();
		this.refreshScopeSummaries();
		if (resume) this.restore(resume);
		else this.refreshRows();
	}

	private returnState(): InspectorResumeState {
		return {
			scopeId: this.context.scope.id,
			snapshotId: this.savedSnapshotFocus?.snapshotId,
			view: this.view,
			selection: rowIdentity(this.rows[this.selection]),
			focus: this.focus,
			unfilteredFocus: this.unfilteredFocus,
			facet: this.facet,
			search: this.search,
			detailVisible: this.detailVisible,
			diagramMode: this.diagramMode,
			egoComponentId: this.egoComponentId,
			shardIndex: this.shardIndex,
			pan: this.pan,
			scroll: this.scroll,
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
		const ego = state.egoComponentId;
		if (ego && this.workspace.flowGraph.nodes.some(({ id }) => id === ego)) this.egoComponentId = ego;
		if (this.view === "DFD" && this.diagramMode === "Mermaid" && this.getShards()?.[state.shardIndex]) {
			this.shardIndex = state.shardIndex;
			this.pan = state.pan;
			this.scroll = state.scroll;
		}
	}

	private finish(result: InspectorResult): void {
		if (this.finished) return;
		this.finished = true;
		this.done(result);
	}

	private requestExport(): void {
		this.finish({
			focus: this.savedSnapshotFocus ?? this.focus,
			action: { kind: "export-html", state: this.returnState() },
		});
	}

	private searchPrompt(): string {
		return `Search (${this.bindingText("tui.select.confirm") || this.bindingText("tui.input.submit")} applies; ! excludes): `;
	}

	invalidate(): void {
		this.diagrams.clear();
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
		if (this.jump) {
			this.handleJumpInput(data);
			if (!this.finished) this.tui.requestRender();
			return;
		}
		if (this.searchInput) {
			if (cancel) {
				this.searchInput = undefined;
			} else if (matches("tui.select.confirm") || matches("tui.input.submit")) {
				this.rememberUnfilteredFocus();
				this.search = this.searchInput.getValue().trim();
				this.searchInput = undefined;
				const currentIdentity = rowIdentity(this.rows[this.selection]) ?? this.focus.record;
				this.applyFilters(this.facet === "All" && !this.search ? this.unfilteredFocus : currentIdentity);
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
		const mermaid = this.view === "DFD" && this.diagramMode === "Mermaid";
		if (cancel) {
			if (!this.dismissLocalMode()) {
				// Snapshot focus is valid only at its captured scope and stage.
				this.finish({ focus: this.savedSnapshotFocus ?? this.focus });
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
		} else if (matches("app.threatModel.jump")) {
			this.jumpIndex ??= buildJumpIndex(
				this.workspace.records,
				[...viewOrder, "Keyboard help", "Export HTML"],
				terminalText,
			);
			this.jump = {
				input: new Input({ prompt: "Jump: " }),
				entries: findJumpEntries(this.jumpIndex, "", this.focus.scopeId),
				selection: 0,
				pageSize: 1,
			};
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
		} else if (matches("app.threatModel.facet")) {
			this.rememberUnfilteredFocus();
			this.facet = facets[(facets.indexOf(this.facet) + 1) % facets.length];
			const currentIdentity = rowIdentity(this.rows[this.selection]) ?? this.focus.record;
			this.applyFilters(this.facet === "All" && !this.search ? this.unfilteredFocus : currentIdentity);
		} else if (matches("app.threatModel.clearFacet")) {
			if (this.facet !== "All") {
				this.facet = "All";
				const currentIdentity = rowIdentity(this.rows[this.selection]) ?? this.focus.record;
				this.applyFilters(this.facet === "All" && !this.search ? this.unfilteredFocus : currentIdentity);
			}
		} else if (this.view === "DFD" && matches("app.threatModel.mode")) {
			this.changeDiagramMode(diagramModes[(diagramModes.indexOf(this.diagramMode) + 1) % diagramModes.length]);
		} else if (row?.ref && matches("app.threatModel.ask")) {
			const focus: UIFocus = { ...this.focus, stage: row.stage ?? views[this.view].stage, record: row.ref };
			this.finish({
				focus: this.savedSnapshotFocus ?? this.focus,
				action: { kind: "ask", state: this.returnState(), focus },
			});
			return;
		} else if (matches("app.threatModel.exportHtml")) {
			this.requestExport();
			return;
		} else if (!this.savedSnapshotFocus && row?.ref && matches("app.threatModel.contest")) {
			this.setFocus(this.focus.scopeId, row.stage ?? views[this.view].stage, row.ref);
			this.finish({
				focus: this.focus,
				action: { kind: "contest", target: row.ref, state: this.returnState() },
			});
			return;
		} else if (!this.savedSnapshotFocus && matches("app.threatModel.regenerate")) {
			this.finish({ focus: this.focus, action: { kind: "regenerate", state: this.returnState() } });
			return;
		} else if (mermaid && matches("app.threatModel.panLeft")) {
			if (this.panLimit > 0) this.pan = Math.max(0, this.pan - this.panStep);
		} else if (mermaid && matches("app.threatModel.panRight")) {
			if (this.panLimit > 0) this.pan = Math.min(this.panLimit, this.pan + this.panStep);
		} else if (mermaid && matches("app.threatModel.panUp")) {
			if (this.scrollLimit > 0) this.scroll = Math.max(0, this.scroll - this.scrollStep);
		} else if (mermaid && matches("app.threatModel.panDown")) {
			if (this.scrollLimit > 0) this.scroll = Math.min(this.scrollLimit, this.scroll + this.scrollStep);
		} else if (mermaid && this.shards && this.shards.length > 1 && matches("tui.editor.cursorLeft")) {
			this.changeShard((this.shardIndex - 1 + this.shards.length) % this.shards.length);
		} else if (mermaid && this.shards && this.shards.length > 1 && matches("tui.editor.cursorRight")) {
			this.changeShard((this.shardIndex + 1) % this.shards.length);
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
			this.moveSelection(-1);
		} else if (matches("tui.select.down") || matches("app.threatModel.rowDown")) {
			this.moveSelection(1);
		} else if (matches("tui.select.pageUp")) {
			this.moveSelection(-this.pageSize);
		} else if (matches("tui.select.pageDown")) {
			this.moveSelection(this.pageSize);
		} else if (row && matches("tui.select.confirm")) {
			if (!row.childScopeId) {
				this.detailVisible = !this.detailVisible;
			} else if (this.savedSnapshotFocus) {
				this.openScope(row.childScopeId);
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

	private handleJumpInput(data: string): void {
		const jump = this.jump;
		if (!jump) return;
		const matches = (binding: Keybinding) => this.keys.matches(data, binding);
		if (matches("tui.select.cancel")) {
			this.jump = undefined;
		} else if (matches("tui.select.confirm") || matches("tui.input.submit")) {
			const selected = jump.entries[jump.selection];
			if (!selected) return;
			this.jump = undefined;
			switch (selected.category) {
				case "command":
					if (selected.command === "Export HTML") {
						this.requestExport();
						return;
					}
					if (selected.command === "Keyboard help") this.helpVisible = true;
					else this.openView(selected.command);
					break;
				case "scope":
					this.openRecord(selected.scopeId, "Scopes", selected.ref);
					break;
				case "zone":
				case "flow":
					this.openRecord(selected.scopeId, "DFD", selected.ref);
					break;
				case "threat":
					this.openRecord(selected.scopeId, "Scenarios", selected.ref);
					break;
				case "mitigation":
					this.openRecord(selected.scopeId, "Mitigations", selected.ref);
					break;
				case "contest":
				case "decision":
					this.openRecord(selected.scopeId, "Decisions", selected.ref, selected.selection);
					break;
			}
			this.detailVisible = selected.category !== "command";
		} else if (matches("tui.select.up") || matches("tui.select.pageUp")) {
			jump.selection = Math.max(0, jump.selection - (matches("tui.select.up") ? 1 : jump.pageSize));
		} else if (matches("tui.select.down") || matches("tui.select.pageDown")) {
			jump.selection = Math.max(
				0,
				Math.min(jump.entries.length - 1, jump.selection + (matches("tui.select.down") ? 1 : jump.pageSize)),
			);
		} else if (editQuery(jump.input, data) && this.jumpIndex) {
			jump.entries = findJumpEntries(this.jumpIndex, jump.input.getValue(), this.focus.scopeId);
			jump.selection = 0;
		}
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
		if (this.jump) return this.jumpLines(width, bounds);
		if (this.helpVisible) {
			return this.helpLines(width, bounds).map((line) => truncateToWidth(line, width, width >= 4 ? "…" : ""));
		}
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
		this.panLimit = 0;
		this.scrollLimit = 0;
		if (this.view === "DFD" && diagramBudget <= 0) this.contextual = undefined;
		const diagram =
			this.view === "DFD" && diagramBudget > 0
				? this.diagramMode === "Mermaid"
					? this.mermaidLines(row, width, diagramBudget)
					: this.contextualLines(row, width, diagramBudget)
				: [];
		this.pageSize = Math.max(1, Math.min(10, listRoom - diagram.length));
		const displayedRows = this.displayedRows();
		const displayedSelection = row ? displayedRows.indexOf(row) : -1;
		const start = Math.max(
			0,
			Math.min(displayedSelection - Math.floor(this.pageSize / 2), displayedRows.length - this.pageSize),
		);
		const body = displayedRows.slice(start, start + this.pageSize).map((entry) => this.rowLine(entry, row));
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
		return [...header, ...diagram, ...body, ...details, ...(hint ? [hint] : [])].map((line) =>
			truncateToWidth(line, width, width >= 4 ? "…" : ""),
		);
	}

	private rowLine(entry: InspectorRow, row: InspectorRow | undefined): string {
		const selected = entry === row;
		const contested =
			this.view !== "Decisions" && (entry.openContestCount ?? this.recordPosture(entry)?.openContestCount);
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
		for (const { triageGroup } of this.rows) if (triageGroup) counts[triageGroup]++;
		const summary = this.theme.fg("muted", triageGroups.map((group) => `${group}: ${counts[group]}`).join("   "));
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
		const start = Math.max(
			0,
			Math.min(this.selection - Math.floor(this.pageSize / 2), this.rows.length - this.pageSize),
		);
		const list = this.rows.slice(start, start + this.pageSize).map((entry) => this.rowLine(entry, row));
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
		return [...header, ...(showSummary ? [summary] : []), ...body, ...(hint ? [hint] : [])]
			.slice(0, bounds)
			.map((line) => truncateToWidth(line, width, width >= 4 ? "…" : ""));
	}

	private triageDetailLines(row: InspectorRow, width: number): string[] {
		if (this.detailVisible) return this.detailLines(row, width);
		return [
			this.theme.fg("muted", `${row.triageGroup ?? "Record"} · Model only`),
			...wrapTextWithAnsi(row.rankDetail ?? row.detail ?? "", width)
				.slice(0, 2)
				.map((line) => this.theme.fg("muted", line)),
		];
	}

	private jumpLines(width: number, bounds: number): string[] {
		const jump = this.jump;
		if (!jump) return [];
		const { theme } = this;
		const query = jump.input.getValue();
		const safeQuery = terminalText(query);
		const queryLine = query === safeQuery ? jump.input.render(width)[0] : theme.fg("accent", `Jump: ${safeQuery}`);
		const header = [
			theme.fg("accent", theme.bold("Threat model · Jump")),
			queryLine,
			theme.fg("muted", "@scope  ~zone  #flow  !threat  +mitigation  ?contest  =decision  >command"),
		].slice(0, Math.max(1, bounds - 1));
		const current = jump.entries[jump.selection];
		const room = Math.max(0, bounds - header.length);
		const footer =
			room >= 3
				? [
						theme.fg(
							"dim",
							[
								`${this.bindingText("tui.select.up")}/${this.bindingText("tui.select.down")} select`,
								`${this.bindingText("tui.select.confirm") || this.bindingText("tui.input.submit")} open`,
								`${this.bindingText("tui.select.cancel")} cancel`,
							].join(" · "),
						),
					]
				: [];
		const preview =
			current && room >= 5
				? [
						theme.fg(
							"muted",
							current.category === "command"
								? "Local navigation"
								: `${current.scopeLabel} · ${current.displayId}`,
						),
						...wrapTextWithAnsi(current.preview, width)
							.slice(0, 2)
							.map((line) => theme.fg("muted", line)),
					]
				: [];
		jump.pageSize = Math.max(1, Math.min(12, room - footer.length - preview.length));
		const start = Math.max(
			0,
			Math.min(jump.selection - Math.floor(jump.pageSize / 2), jump.entries.length - jump.pageSize),
		);
		const items = jump.entries.slice(start, start + jump.pageSize).map((entry, index) => {
			const selected = start + index === jump.selection;
			const context =
				entry.category === "command"
					? ""
					: entry.category === "scope"
						? entry.parentScopeLabel
							? ` · ${entry.parentScopeLabel}`
							: ""
						: ` · ${entry.scopeLabel}`;
			return theme.fg(
				selected ? "accent" : "text",
				`${selected ? "→ " : "  "}${entry.category} · ${entry.label}${context}`,
			);
		});
		if (!items.length) items.push(theme.fg("muted", "No matching records or commands."));
		return [...header, ...items, ...preview, ...footer]
			.slice(0, bounds)
			.map((line) => truncateToWidth(line, width, width >= 4 ? "…" : ""));
	}

	private headerLines(width: number, room: number): string[] {
		const { theme } = this;
		const diagram = this.view === "DFD" ? ` · ${this.diagramModeLabel()}` : "";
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
		const alert = this.savedSnapshotFocus ? theme.fg("muted", "Read-only snapshot") : this.coverageAlert();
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
			line(key("app.threatModel.exportHtml"), "Export HTML privately (also in Jump: >export html)."),
			line(
				key("app.threatModel.jump"),
				"Jump locally: @scope ~zone #flow !threat +mitigation ?contest =decision >command",
			),
			line(key("app.threatModel.search"), "Search visible records; !term excludes a match. Submit to apply."),
			line(
				key("app.threatModel.facet", "app.threatModel.clearFacet"),
				"Cycle Boundary, Now, Unknown, Contested, Stale / clear facet",
			),
			line(key("app.threatModel.mode"), "DFD: Zones, Scope, Ego (one hop), Mermaid"),
			line(
				key(
					"app.threatModel.panLeft",
					"app.threatModel.panRight",
					"app.threatModel.panUp",
					"app.threatModel.panDown",
				),
				"Mermaid: pan / scroll diagram",
			),
			line(key("tui.editor.cursorLeft", "tui.editor.cursorRight"), "Mermaid: previous / next shard"),
			line(
				key("app.threatModel.contest", "app.threatModel.regenerate"),
				"Contest selected record / regenerate live draft",
			),
			"Boundary and contest use model records; a Now rank is not a verified finding.",
			"Unknown includes model gaps; Stale uses only host-checked evidence.",
		]
			.filter(Boolean)
			.flatMap((text) => wrapTextWithAnsi(text, width))
			.slice(0, bounds);
	}

	private hintLine(row: InspectorRow | undefined, width: number): string {
		const bindingText = (binding: Keybinding) => this.bindingText(binding);
		const hint = (binding: Keybinding, label: string) => {
			const key = bindingText(binding);
			return key ? `${key} ${label}` : "";
		};
		const confirm = row?.childScopeId
			? this.savedSnapshotFocus
				? "open child"
				: "drill"
			: this.detailVisible
				? "hide details"
				: "details";
		const hasLocalMode =
			this.detailVisible ||
			Boolean(this.searchInput) ||
			Boolean(this.search) ||
			this.facet !== "All" ||
			(this.view === "DFD" && this.diagramMode !== this.defaultDiagramMode());
		const tabs = [bindingText("app.threatModel.nextView"), bindingText("app.threatModel.prevView")].filter(Boolean);
		const horizontal = [bindingText("app.threatModel.panLeft"), bindingText("app.threatModel.panRight")].filter(
			Boolean,
		);
		const vertical = [bindingText("app.threatModel.panUp"), bindingText("app.threatModel.panDown")].filter(Boolean);
		const shards = [bindingText("tui.editor.cursorLeft"), bindingText("tui.editor.cursorRight")].filter(Boolean);
		const filters = [hint("app.threatModel.search", "search"), hint("app.threatModel.facet", "filter")];
		const review = [
			!this.savedSnapshotFocus && row?.ref ? hint("app.threatModel.contest", "contest") : "",
			!this.savedSnapshotFocus ? hint("app.threatModel.regenerate", "regenerate") : "",
		];
		const canOpenRecord =
			(this.view === "Triage" && Boolean(row?.ref && row.stage)) ||
			(this.view === "Decisions" && Boolean(row?.ref && this.resolveTarget(row.ref, this.focus.scopeId).view));
		// Place controls for the current view first when the footer has limited room.
		const hints = [
			hint("tui.select.cancel", hasLocalMode ? "dismiss" : "close"),
			hint("app.threatModel.help", "help"),
			this.scrollLimit && vertical.length ? `${vertical.join("/")} scroll` : "",
			this.panLimit && horizontal.length ? `${horizontal.join("/")} pan` : "",
			...(this.view === "DFD" ? [hint("app.threatModel.mode", "mode"), ...filters] : []),
			...(this.view === "Scopes" ? review : []),
			tabs.length ? `${tabs.join("/")} views` : "",
			...(this.view !== "Scopes" ? review : []),
			hint("app.threatModel.jump", "jump"),
			...(this.view !== "DFD" ? filters : []),
			row ? hint("tui.select.confirm", confirm) : "",
			canOpenRecord ? hint("tui.editor.cursorRight", "open record") : "",
			this.view === "DFD" && this.diagramMode === "Mermaid" && this.shards && this.shards.length > 1 && shards.length
				? `${shards.join("/")} shards`
				: "",
			this.context.scope.parentId ? hint("app.threatModel.back", "parent") : "",
			row?.childScopeId && !this.savedSnapshotFocus ? hint("tui.editor.cursorRight", "browse child") : "",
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

	private getShards(): MermaidDfdShard[] | null {
		if (this.shards !== undefined) return this.shards;
		try {
			this.diagramModel ??= diagramModel(this.workspace);
			const { graph, records } = this.diagramModel;
			const dataFlows = records.dataFlows.filter(({ id }) => this.diagramFlowIds.has(id));
			this.shards = compileMermaidDfd(graph, { ...records, dataFlows }, this.context.scope.id);
		} catch {
			this.shards = null;
		}
		return this.shards;
	}

	private changeShard(index: number): void {
		this.shardIndex = index;
		this.pan = 0;
		this.panLimit = 0;
		this.scroll = 0;
		this.scrollLimit = 0;
	}

	private relatedShardIndexes(row: InspectorRow | undefined, shards: MermaidDfdShard[]): number[] {
		const ref = row?.ref;
		if (ref?.kind === "data-flow") {
			return shards.filter(({ dataFlowIds }) => dataFlowIds.includes(ref.id)).map(({ index }) => index);
		}
		if (ref?.kind !== "trust-zone") return [];
		const zone = this.context.trustZones.find(({ id }) => id === ref.id);
		const components = new Set(zone?.flowNodeIds);
		const flows = new Set(
			this.workspace.records.dataFlows
				.filter(({ sourceZoneId, targetZoneId }) => sourceZoneId === ref.id || targetZoneId === ref.id)
				.map(({ id }) => id),
		);
		return shards
			.filter(
				({ componentIds, dataFlowIds }) =>
					componentIds.some((id) => components.has(id)) || dataFlowIds.some((id) => flows.has(id)),
			)
			.map(({ index }) => index);
	}

	private showRelatedShard(row: InspectorRow | undefined): void {
		this.relatedShards = [];
		if (this.view !== "DFD" || this.diagramMode !== "Mermaid" || !row) return;
		const shards = this.getShards();
		if (!shards) return;
		this.relatedShards = this.relatedShardIndexes(row, shards);
		if (this.relatedShards.length && !this.relatedShards.includes(this.shardIndex)) {
			this.changeShard(this.relatedShards[0]);
		}
	}

	private renderShard(shard: MermaidDfdShard, direction: "LR" | "TD"): RenderedMermaid | undefined {
		const key = `${shard.index}:${direction}`;
		if (!this.diagrams.has(key)) {
			// Lovely Mermaid decodes HTML-style numeric entities once; keep the canonical shard unchanged.
			const adapted = shard.source.replace(/"([^"\n]*)"/gu, (quoted) => quoted.replace(/#(\d+);/gu, "&#$1;"));
			const source = direction === "LR" ? adapted : adapted.replace(/^flowchart LR\b/u, "flowchart TD");
			let art: RenderedMermaid | undefined;
			try {
				art = renderThemedMermaid(source, this.theme);
			} catch {
				// Renderer failures must not hide the record list.
			}
			this.diagrams.set(key, art);
		}
		return this.diagrams.get(key);
	}

	private defaultDiagramMode(): DiagramMode {
		return this.context.scope.parentId ? "Scope" : "Zones";
	}

	private diagramModeLabel(): string {
		switch (this.diagramMode) {
			case "Zones":
				return "Level 1 · Zones";
			case "Scope":
				return "Level 2 · Scope";
			case "Ego":
				return "Ego · one hop";
			case "Mermaid":
				return "Mermaid";
		}
	}

	private changeDiagramMode(mode: DiagramMode): void {
		this.diagramMode = mode;
		this.egoComponentId = undefined;
		this.contextual = undefined;
		this.detailVisible = false;
		this.changeShard(0);
		this.showRelatedShard(this.rows[this.selection]);
	}

	private contextualLines(row: InspectorRow | undefined, width: number, room: number): string[] {
		const muted = (text: string) => this.theme.fg("muted", text);
		const mode = this.diagramMode;
		if (mode === "Mermaid") return [];
		const selectedId = row?.ref?.kind === "data-flow" ? row.ref.id : undefined;
		const key = JSON.stringify([mode, width, room, selectedId, this.egoComponentId]);
		if (this.contextual?.key !== key) {
			const renderer =
				mode === "Zones" ? renderLevel1ZoneDfd : mode === "Scope" ? renderLevel2ScopeDfd : renderEgoGraphDfd;
			try {
				this.diagramModel ??= diagramModel(this.workspace);
				const { graph, records } = this.diagramModel;
				const result = renderer(graph, records, {
					scopeId: this.context.scope.id,
					width,
					height: Math.max(1, room - 1),
					selectedId,
					componentId: this.egoComponentId,
					flowIds: this.diagramFlowIds,
				});
				this.egoComponentId = result.componentId ?? this.egoComponentId;
				const resolvedKey = JSON.stringify([mode, width, room, selectedId, this.egoComponentId]);
				this.contextual = { key: resolvedKey, result };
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

	private mermaidLines(row: InspectorRow | undefined, width: number, room: number): string[] {
		const muted = (text: string) => this.theme.fg("muted", text);
		const shards = this.getShards();
		const shard = shards?.[this.shardIndex];
		if (!shards || !shard) return [muted("DFD unavailable · see records below")];
		const related = this.relatedShards;
		const relation = !row
			? "No row selected"
			: related.includes(shard.index)
				? row.ref?.kind === "data-flow"
					? "Selected flow shown"
					: "Related to selected zone"
				: related.length
					? `Selection relates to shard ${related[0] + 1}`
					: "Selection not mapped to a diagram shard";
		const title = `DFD ${shard.index + 1}/${shards.length}`;
		const presence = shard.dataFlowIds.length ? " · Model only" : " · No modeled flow";
		const resize = muted(`Resize terminal to show DFD · ${title}`);
		if (!shard.componentIds.length && !shard.dataFlowIds.length) return [muted(`${title}${presence} · ${relation}`)];
		if (width < minDiagramWidth || room < 4) return [resize];
		const diagramHeight = room - 1;
		const lr = this.renderShard(shard, "LR");
		const lrFits = lr && !lr.warnings.length && lr.width <= width && lr.lines.length <= diagramHeight;
		const td = lrFits ? undefined : this.renderShard(shard, "TD");
		const clean = [lr, td].filter((art): art is RenderedMermaid => !!art && !art.warnings.length);
		const fitting = clean.filter((art) => art.lines.length <= diagramHeight);
		const art =
			fitting.find((art) => art.width <= width) ??
			fitting.sort((a, b) => a.width - b.width)[0] ??
			clean.sort((a, b) => a.lines.length - b.lines.length || a.width - b.width)[0];
		if (!art) return [muted("DFD rendering unavailable · see records below")];
		this.panLimit = Math.max(0, art.width - width);
		this.panStep = Math.max(1, Math.floor(width / 3));
		this.pan = Math.min(this.panLimit, this.pan);
		this.scrollLimit = Math.max(0, art.lines.length - diagramHeight);
		this.scrollStep = Math.max(1, Math.floor(diagramHeight / 2));
		this.scroll = Math.min(this.scrollLimit, this.scroll);
		const visibleLines = art.lines.slice(this.scroll, this.scroll + diagramHeight);
		const rows = this.scrollLimit
			? ` · rows ${this.scroll + 1}–${this.scroll + visibleLines.length}/${art.lines.length}`
			: "";
		const columns = this.panLimit ? ` · cols ${this.pan + 1}–${this.pan + width}/${art.width}` : "";
		return [
			muted(`${title}${rows}${columns}${presence} · ${relation}`),
			...visibleLines.map((line) =>
				this.pan || visibleWidth(line) > width ? sliceByColumn(line, this.pan, width, true) : line,
			),
		];
	}

	private recordPosture(row: InspectorRow): RecordPostureSummary | undefined {
		return row.ref && this.posture?.get(`${row.ref.kind}:${row.ref.id}`);
	}

	private detailLines(row: InspectorRow, width: number): string[] {
		const firstId = row.evidenceIds?.[0];
		const first = firstId === undefined ? undefined : this.evidence.get(firstId);
		const extra = (row.evidenceIds?.length ?? 0) - 1;
		const lastCheck =
			first && !this.savedSnapshotFocus ? `; last check: ${this.evidenceFreshness.get(first.id) ?? "unknown"}` : "";
		const evidenceText = first
			? `Evidence (${first.provenance.kind}${lastCheck}${extra > 0 ? `; +${extra}` : ""}): ${terminalText(first.summary)}`
			: row.ref
				? "Evidence: none recorded"
				: "";
		const detail = row.ref ? `${row.ref.kind} ${terminalText(row.ref.id)} · ${row.detail ?? ""}` : (row.detail ?? "");
		const posture = this.view !== "Decisions" ? this.recordPosture(row) : undefined;
		const review = posture?.latestContest
			? `Open contest: ${terminalText(posture.latestContest.raisedBy)} · ${terminalText(posture.latestContest.concern)}`
			: posture?.latestDecision
				? `Decision [${posture.latestDecision.outcome}]: ${terminalText(posture.latestDecision.decidedBy)} · ${terminalText(posture.latestDecision.rationale)}`
				: this.view !== "Decisions" && row.ref && !this.posture && !this.savedSnapshotFocus
					? "Review summary unavailable"
					: "";
		const wrapWidth = Math.max(1, width);
		return [
			...(row.rankDetail ? wrapTextWithAnsi(row.rankDetail, wrapWidth).slice(0, 2) : []),
			...(review ? wrapTextWithAnsi(review, wrapWidth).slice(0, 2) : []),
			...(detail ? wrapTextWithAnsi(detail, wrapWidth).slice(0, 2) : []),
			...(evidenceText ? wrapTextWithAnsi(evidenceText, wrapWidth).slice(0, 2) : []),
		].map((line) => this.theme.fg("muted", line));
	}

	private displayedRows(): readonly InspectorRow[] {
		const current = this.rows[this.selection]?.ref;
		const { egoFlowIds, selectableIds, componentId } = this.contextual?.result ?? {
			egoFlowIds: undefined,
			selectableIds: [],
			componentId: undefined,
		};
		const flowIds = egoFlowIds ?? selectableIds;
		if (this.view !== "DFD" || this.diagramMode !== "Ego" || !componentId || current?.kind !== "data-flow") {
			return this.rows;
		}
		if (!flowIds.includes(current.id)) return this.rows;
		const byId = new Map(
			this.rows.flatMap((row) => (row.ref?.kind === "data-flow" ? [[row.ref.id, row] as const] : [])),
		);
		return flowIds.flatMap((id) => {
			const row = byId.get(id);
			return row ? [row] : [];
		});
	}

	private moveSelection(delta: number): void {
		const rows = this.displayedRows();
		const current = this.rows[this.selection];
		const at = current ? rows.indexOf(current) : -1;
		const next = Math.min(rows.length - 1, Math.max(0, at + delta));
		if (next >= 0) this.select(this.rows.indexOf(rows[next]));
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
		this.showRelatedShard(row);
	}

	private setFocus(scopeId: string, stage: StageId, record?: ModelRecordRef): void {
		const snapshotId = this.savedSnapshotFocus?.snapshotId;
		this.focus = { scopeId, stage, ...(record && { record }), ...(snapshotId && { snapshotId }) };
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
		this.egoComponentId = undefined;
		this.contextual = undefined;
		this.shards = undefined;
		this.diagrams.clear();
		this.changeShard(0);
	}

	private openScope(scopeId: string, record?: ModelRecordRef): void {
		this.openRecord(scopeId, this.view, record);
	}

	private openRecord(scopeId: string, view: View, record?: ModelRecordRef, selection?: RowIdentity): void {
		if (scopeId !== this.context.scope.id) {
			this.context = getScopeContext(this.workspace, scopeId);
			this.refreshScopeSummaries();
		}
		this.view = view;
		this.setFocus(scopeId, views[view].stage, record);
		this.resetViewControls();
		this.refreshRows(selection);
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
		if (this.savedSnapshotFocus) return;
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
			return this.savedSnapshotFocus ? " (recorded in snapshot)" : " (live rank unavailable)";
		}
		if (this.facet === "Stale" && (this.savedSnapshotFocus || this.queryContext.evidenceFreshness === undefined)) {
			return " (no live evidence check)";
		}
		if (this.facet === "Contested" && !this.posture) return " (review summary unavailable)";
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
				return row.unknown === true || row.evidenceIds?.length === 0;
			case "Contested":
				return this.view === "Decisions"
					? row.contestId !== undefined && this.openContestIds?.has(row.contestId) === true
					: (row.openContestCount ?? this.recordPosture(row)?.openContestCount ?? 0) > 0;
			case "Stale":
				return row.evidenceIds?.some((id) => this.evidenceFreshness.get(id) === "stale") === true;
		}
	}

	private rememberUnfilteredFocus(): void {
		if (this.facet === "All" && !this.search) {
			this.unfilteredFocus = rowIdentity(this.rows[this.selection]) ?? this.focus.record;
		}
	}

	private refreshRows(selection?: RowIdentity): void {
		if (
			(this.view === "Triage" || this.view === "Mitigations") &&
			!this.savedSnapshotFocus &&
			this.liveRanks === undefined
		) {
			this.liveRanks = this.readLiveRanks();
		}
		this.unfilteredRows = modelRows(
			this.workspace,
			this.context,
			this.view,
			this.savedSnapshotFocus ? undefined : this.liveRanks,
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
		this.egoComponentId = undefined;
		this.shards = undefined;
		this.diagrams.clear();
		this.changeShard(0);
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
		this.showRelatedShard(row);
	}
}
