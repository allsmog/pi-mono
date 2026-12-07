import { createHash, randomUUID } from "node:crypto";
import { lstat, mkdir, readdir, realpath, stat, writeFile } from "node:fs/promises";
import { userInfo } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { getKeybindings } from "@earendil-works/pi-tui";
import { getAgentDir, VERSION } from "../../config.ts";
import {
	type BeforeAgentStartEvent,
	type ExtensionAPI,
	type ExtensionContext,
	isToolCallEventType,
	type ToolCallEvent,
	type ToolResultEvent,
} from "../../core/extensions/types.ts";
import { resolveReadPathAsync, resolveToCwd } from "../../core/tools/path-utils.ts";
import { type GitMetadata, readGitMetadata } from "../../flow/git-metadata.ts";
import { analyzeProjectFlow } from "../../flow/project-analysis.ts";
import type { FlowGraph } from "../../flow/types.ts";
import { exportThreatModelHtml } from "../../threat-model/exporters/html.ts";
import { exportThreatModelMarkdown } from "../../threat-model/exporters/markdown.ts";
import {
	findReviewTargets,
	type ReviewAction,
	recordOwnerScopeId,
	recordReviewAction,
} from "../../threat-model/review.ts";
import { summarizeContestReview } from "../../threat-model/risk/prioritizer.ts";
import { adaptFlowGraph, hashFlowGraphSources } from "../../threat-model/scope/flow-adapter.ts";
import { scanWorkspaceManifests } from "../../threat-model/scope/manifest-scanner.ts";
import {
	createSecretRedactor,
	sanitizeToolResult,
	unwrapUntrustedPayload,
} from "../../threat-model/security/result-sanitizer.ts";
import { isWorkspaceSourceDirectory, isWorkspaceSourcePath } from "../../threat-model/security/tool-guard.ts";
import {
	completedStagesForScope,
	recordedSurveyFingerprints,
	recordStageCompletion,
} from "../../threat-model/workspace/completions.ts";
import { getScopeContext } from "../../threat-model/workspace/hierarchy.ts";
import { applyWorkspaceEdit, type WorkspaceEditProposal } from "../../threat-model/workspace/live-editor.ts";
import type { WorkspaceQueryContext } from "../../threat-model/workspace/query-engine.ts";
import {
	checkWorkspaceFreshness,
	type EvidenceFreshness,
	reconcileWorkspaceSurvey,
	type WorkspaceFreshnessOptions,
	type WorkspaceFreshnessReport,
} from "../../threat-model/workspace/staleness.ts";
import {
	type StoredWorkspace,
	WorkspaceStore,
	withoutGraphExcerpts,
	workspaceCapacityMessage,
} from "../../threat-model/workspace/store.ts";
import { listRecordedWorkspaceOverrides } from "../../threat-model/workspace/validation.ts";
import type { StageId, ThreatModelWorkspace } from "../../threat-model/workspace.ts";
import {
	type ChatToolAction,
	type ChatToolStatus,
	prepareThreatModelChat,
	registerThreatModelChatTools,
	THREAT_MODEL_CHAT_TOOL_NAMES,
} from "./chat-tools.ts";
import { renderFocusGrounding, resolveThreatModelFocus } from "./compaction.ts";
import { terminalUnsafeChars } from "./dfd-views.ts";
import { type DraftPass, type GeneratedStage, pairedStages } from "./prompts.ts";
import { StageFailure, type StageFailureCode } from "./stage-failure.ts";
import {
	draftThreatModelPass,
	draftThreatModelStage,
	type StageProgressEvent,
	supportsPairedDrafts,
} from "./stage-tools.ts";
import {
	buildStageCardMessage,
	createThreatModelStageDisplay,
	describeStageFailure,
	registerThreatModelStageRenderer,
	type StageCardData,
	type StageReceipt,
} from "./stream-ui.ts";
import { type InspectorResult, type InspectorResumeState, inspectThreatModel } from "./tui.ts";

const stages: readonly GeneratedStage[] = ["S1", "S2", "S3", "S4", "S5", "S6"];
const feature = "threat-model";
const chatAnchor = "threat-model-chat-anchor";
const chatToolNames = new Set<string>(THREAT_MODEL_CHAT_TOOL_NAMES);
const readOnlyBuiltinTools = new Set(["read", "grep", "find", "ls"]);
const probeExcludedDirs = new Set([".git", "node_modules", "dist", "target", "build", "vendor", "venv", "__pycache__"]);

class GenerationCancelled extends Error {}
class StageGenerationError extends Error {}

interface RepoProbe {
	digest: string;
	/** Read from Git's files; Pi never runs Git in the surveyed tree, whose config can execute commands. */
	git?: GitMetadata;
}

interface SurveyContext {
	token: string;
	graph: FlowGraph;
	manifests: Awaited<ReturnType<typeof scanWorkspaceManifests>>;
	fingerprints: NonNullable<WorkspaceFreshnessOptions["surveyFingerprints"]>;
	report: WorkspaceFreshnessReport;
	probe?: RepoProbe;
	head?: GitMetadata;
}

interface SessionWorkspace {
	root: string;
	directory: string;
	key: string;
	store: WorkspaceStore;
	sessionId: string;
	handoff?: {
		state: InspectorResumeState;
		draft: string;
		token: string;
		groundingSkipped?: boolean;
		/** Active tools before the handoff limited them, restored when the handoff ends. */
		previousTools: string[];
	};
	repoProbe?: RepoProbe;
	/** Whether the user let repository instruction files (AGENTS.md and the like) into handoff chat this session. */
	projectInstructions?: "allowed" | "withheld";
	freshness?: {
		token: string;
		evidence: EvidenceFreshness[];
		pendingStages?: WorkspaceQueryContext["pendingStages"];
		staleReviewScopes?: ReadonlySet<string>;
	};
}
type Navigation = Exclude<ChatToolAction, { kind: "edit" }>;
type SaveFailureCode = Extract<
	Parameters<typeof describeStageFailure>[0],
	"TM_STAGE_SAVE_CONFLICT" | "TM_STAGE_SAVE_FAILED"
>;
interface PendingAction {
	run: symbol;
	owner: SessionWorkspace;
	token: string;
	action: Navigation;
	scopeId: string;
}

/**
 * Pi owns the workbench controls and writes; repository data never authorizes either. Chat edits through tm_* tools
 * need an explicit approval that defaults to Decline. While an Ask Pi handoff is active, chat is limited to tm_* tools
 * and read-only built-ins, so injected repository text cannot reach shell or file-write tools from the workbench.
 */
export default function threatModelExtension(pi: ExtensionAPI): void {
	let active: SessionWorkspace | undefined;
	let currentOperation: AbortController | undefined;
	let pending: PendingAction | undefined;
	let chatRun: symbol | undefined;
	let commandRun: symbol | undefined;
	let commandController: AbortController | undefined;
	let lifecycle = 0;
	const isActive = (ctx: ExtensionContext): boolean => active?.sessionId === ctx.sessionManager.getSessionId();
	const activate = async (ctx: ExtensionContext): Promise<SessionWorkspace | undefined> => {
		if (active && isActive(ctx)) return active;
		const opening = lifecycle;
		const sessionId = ctx.sessionManager.getSessionId();
		const root = await realpath(ctx.cwd);
		const directory = await privateWorkspaceDirectory(root);
		if (opening !== lifecycle || sessionId !== ctx.sessionManager.getSessionId()) return undefined;
		const key = createHash("sha256").update(root).digest("hex");
		active = {
			root,
			directory,
			key,
			store: new WorkspaceStore(directory, key),
			sessionId,
		};
		const chatTools = ctx.hasUI ? THREAT_MODEL_CHAT_TOOL_NAMES : (["tm_query"] as const);
		pi.setActiveTools([...new Set([...pi.getActiveTools(), ...chatTools])]);
		return active;
	};
	const clearHandoff = (owner: SessionWorkspace, ctx: ExtensionContext): void => {
		if (!owner.handoff) return;
		// Never discard user edits or another extension's draft.
		if (ctx.ui.getEditorText() === owner.handoff.draft) ctx.ui.setEditorText("");
		ctx.ui.setWidget(chatAnchor, undefined);
		pi.setActiveTools(owner.handoff.previousTools);
		owner.handoff = undefined;
	};
	const reset = (ctx: ExtensionContext): void => {
		lifecycle++;
		const hadWorkspace = active !== undefined;
		if (active) clearHandoff(active, ctx);
		active = undefined;
		commandRun = undefined;
		commandController?.abort();
		commandController = undefined;
		currentOperation?.abort();
		currentOperation = undefined;
		pending = undefined;
		chatRun = undefined;
		const currentTools = pi.getActiveTools();
		const remainingTools = currentTools.filter((name) => !chatToolNames.has(name));
		if (remainingTools.length !== currentTools.length) pi.setActiveTools(remainingTools);
		if (hadWorkspace) ctx.ui.setStatus(feature, undefined);
	};
	const showFocus = (ctx: ExtensionContext, owner: SessionWorkspace, stored: StoredWorkspace | undefined): void => {
		if (active === owner && isActive(ctx) && ctx.hasUI)
			ctx.ui.setStatus(feature, stored && focusStatus(owner, stored));
	};

	const navigate = async (
		owner: SessionWorkspace,
		stored: StoredWorkspace,
		action: Navigation,
		scopeId: string,
		ctx: ExtensionContext,
		signal = ctx.signal,
		commandSurvey?: { current?: SurveyContext },
	): Promise<StoredWorkspace> => {
		if (signal?.aborted) throw new GenerationCancelled();
		if (action.kind === "drill") {
			const { workspace } = stored;
			getScopeContext(workspace, scopeId);
			const focus = { scopeId, stage: "S1" as const };
			const focused = isDeepStrictEqual(workspace.focus, focus)
				? stored
				: await saveCheckedWorkspace(owner, stored, { ...workspace, focus });
			showFocus(ctx, owner, focused);
			if (signal?.aborted) throw new GenerationCancelled();
			if (commandSurvey?.current && commandSurvey.current.token === stored.token) {
				commandSurvey.current.token = focused.token;
			}
			if (!nextStages(focused.workspace, scopeId).length) return focused;
			return runGeneration(owner, focused, scopeId, "resume", ctx, signal, commandSurvey);
		}
		return runGeneration(owner, stored, scopeId, "regenerate", ctx, signal, commandSurvey);
	};

	const runGeneration = async (
		owner: SessionWorkspace,
		loaded: StoredWorkspace | undefined,
		scopeId: string | undefined,
		mode: "inspect" | "resume" | "regenerate",
		ctx: ExtensionContext,
		requestSignal = ctx.signal,
		commandSurvey?: { current?: SurveyContext },
	): Promise<StoredWorkspace> => {
		if (currentOperation) throw new Error("Modeling is already running.");
		const controller = new AbortController();
		currentOperation = controller;
		const signal = requestSignal ? AbortSignal.any([controller.signal, requestSignal]) : controller.signal;
		let display: ReturnType<typeof createThreatModelStageDisplay>;
		let stopListening: (() => void) | undefined;
		let stored = loaded;
		let saveConflict = false;
		const setStatus = (text: string): void => {
			if (active === owner && isActive(ctx) && ctx.hasUI) ctx.ui.setStatus(feature, text);
		};
		const notify = (message: string, level: "info" | "warning" | "error"): void => {
			if (active === owner && isActive(ctx)) ctx.ui.notify(message, level);
		};
		const restoreFocus = () => {
			if (currentOperation === controller) showFocus(ctx, owner, saveConflict ? undefined : stored);
		};
		try {
			signal.throwIfAborted();
			signal.addEventListener("abort", restoreFocus, { once: true });
			stopListening = ctx.ui.onTerminalInput((input) => {
				if (!getKeybindings().matches(input, "app.interrupt")) return;
				controller.abort();
				return { consume: true };
			});

			if (mode === "inspect" && loaded && owner.repoProbe && matchingFreshness(owner, loaded)) {
				const probe = await probeRepo(owner.root, loaded.workspace, signal);
				signal.throwIfAborted();
				if (sameRepoProbe(owner.repoProbe, probe)) return loaded;
			}

			let currentGraph: FlowGraph;
			let manifests: Awaited<ReturnType<typeof scanWorkspaceManifests>>;
			let fingerprints: NonNullable<WorkspaceFreshnessOptions["surveyFingerprints"]>;
			let report: WorkspaceFreshnessReport;
			let head: GitMetadata | undefined;
			// Re-probe the surveyed paths after drafting to detect edits made while stages were running.
			let surveyProbe: { workspace: ThreatModelWorkspace; probe?: RepoProbe };
			const sharedSurvey =
				loaded && commandSurvey?.current?.token === loaded.token
					? { loaded, survey: commandSurvey.current }
					: undefined;
			if (sharedSurvey) {
				stored = sharedSurvey.loaded;
				currentGraph = sharedSurvey.survey.graph;
				manifests = sharedSurvey.survey.manifests;
				fingerprints = sharedSurvey.survey.fingerprints;
				report = sharedSurvey.survey.report;
				head = sharedSurvey.survey.head;
				surveyProbe = { workspace: sharedSurvey.loaded.workspace, probe: sharedSurvey.survey.probe };
			} else {
				setStatus("Threat model: surveying static architecture");
				const [graph, scannedManifests, gitHead] = await Promise.all([
					analyzeProjectFlow(owner.root, { mode: "predigest", signal }),
					scanWorkspaceManifests(owner.root, signal),
					readGitMetadata(owner.root),
				]);
				signal.throwIfAborted();
				manifests = scannedManifests;
				head = gitHead;
				// Hash the files that scanner evidence cites so a later edit marks that evidence stale.
				const sourceHashes = await hashFlowGraphSources(owner.root, graph, signal);
				const surveyed = loaded?.workspace ?? seedWorkspace(graph, manifests, sourceHashes);
				const update = await reconcileWorkspaceSurvey(surveyed, graph, manifests, signal, { sourceHashes });
				signal.throwIfAborted();
				currentGraph = update.survey;
				fingerprints = update.fingerprints;
				const workspace = applyGitSurveyStamp(update.workspace, head);
				if (loaded) {
					stored = workspace === loaded.workspace ? loaded : await saveCheckedWorkspace(owner, loaded, workspace);
				} else {
					signal.throwIfAborted();
					stored = await owner.store.save(workspace, null);
				}
				signal.throwIfAborted();
				report = await checkWorkspaceFreshness(stored.workspace, {
					root: owner.root,
					graph: withCurrentRevision(currentGraph, head),
					surveyFingerprints: fingerprints,
					signal,
				});
				signal.throwIfAborted();
				owner.freshness = checkedFreshness(stored, fingerprints, report);
				owner.repoProbe = await probeFilesystem(owner.root, stored.workspace, head, signal);
				surveyProbe = { workspace: stored.workspace, probe: owner.repoProbe };
				if (commandSurvey) {
					commandSurvey.current = {
						token: stored.token,
						graph: currentGraph,
						manifests,
						fingerprints,
						report,
						probe: owner.repoProbe,
						head,
					};
				}
			}

			const selected = scopeId ?? resolveLiveScopeId(stored.workspace);
			getScopeContext(stored.workspace, selected);
			if (mode === "inspect") return stored;
			const currentFingerprints = fingerprints.get(selected)!;
			const initial = nextStages(stored.workspace, selected);
			let planned = initial;
			const freshnessGraph = withCurrentRevision(currentGraph, head);
			const checkFreshness = (workspace: ThreatModelWorkspace) =>
				checkWorkspaceFreshness(workspace, {
					root: owner.root,
					graph: freshnessGraph,
					surveyFingerprints: fingerprints,
					signal,
				});
			let targets: WorkspaceFreshnessReport["regenerationTargets"] = [];
			const changedSurveyStages = new Set<"S1" | "S2">();
			if (mode === "regenerate") {
				targets = report.regenerationTargets.filter((target) => target.scopeId === selected);
				const recorded = recordedSurveyFingerprints(stored.workspace).get(selected);
				for (const stage of ["S1", "S2"] as const) {
					if (recorded?.[stage] !== currentFingerprints[stage]) changedSurveyStages.add(stage);
				}
				planned = stages.filter(
					(stage) =>
						initial.includes(stage) ||
						((stage === "S1" || stage === "S2") && changedSurveyStages.has(stage)) ||
						targets.some((target) => target.stage === stage && target.action === "regenerate"),
				);
				if (targets.some((target) => target.action === "review"))
					notify(
						"A prior review cites changed or unavailable evidence. Revisit it in Decisions; attribution was not changed.",
						"warning",
					);
				if (!planned.length && !initial.includes("S7")) {
					notify("No stale or unavailable stage records to regenerate in this scope.", "info");
					return stored;
				}
			}
			const inventory = new Map(currentGraph.files.map(({ path, componentId }) => [path, componentId]));
			for (const { provenance } of manifests.evidence)
				if (provenance.kind === "source" && !inventory.has(provenance.file)) inventory.set(provenance.file, "");
			const generated = planned.filter((stage) => stage !== "S7");
			const publish = (event: StageReceipt) => {
				if (active !== owner || !isActive(ctx)) return;
				// A custom entry is a durable transcript card that never enters model context or compaction.
				const { customType, content } = buildStageCardMessage(event);
				pi.appendEntry<StageCardData>(customType, { content });
			};
			const passes: readonly DraftPass[] = ["D1", "A1", "A2"];
			// An incomplete existing pair or an explicitly incompatible transport retains standalone drafting.
			const paired = mode === "resume" && supportsPairedDrafts(ctx.model);
			for (let index = 0; index < generated.length; index++) {
				const stage = generated[index];
				const pass = paired
					? passes.find((key) => pairedStages[key][0] === stage && pairedStages[key][1] === generated[index + 1])
					: undefined;
				const second = pass ? pairedStages[pass][1] : undefined;
				const label = pass && second ? `${pass} (${stage}/${second})` : stage;
				signal.throwIfAborted();
				setStatus(`Threat model: drafting ${label}`);
				display = createThreatModelStageDisplay(ctx.ui, stage);
				let filesRead = 0;
				let draftError: StageFailureCode | undefined;
				let saving = false;
				try {
					const options = {
						workspace: stored.workspace,
						surveyGraph: currentGraph,
						scopeId: selected,
						root: owner.root,
						inventory,
						signal,
						onProgress(event: StageProgressEvent) {
							// On cancellation the stage can flush one last sanitized text delta.
							if (active !== owner || !isActive(ctx) || (signal.aborted && event.kind !== "text-delta")) return;
							switch (event.kind) {
								case "stage-start":
									setStatus(`Threat model: ${label} · round ${event.round}/${event.maxRounds}`);
									break;
								case "stage-complete":
									filesRead = event.filesRead;
									if (event.uncovered)
										ctx.ui.notify(
											`${label}: the model left ${event.uncovered} scoped rows without a draft; review or regenerate them.`,
											"warning",
										);
									break;
								case "stage-error":
									draftError = event.reason;
									break;
								case "stage-metrics":
								case "text-delta":
								case "tool-call":
								case "tool-result":
									display?.onProgress(event);
									break;
							}
						},
					};
					const draft = pass
						? await draftThreatModelPass({ ...options, pass, manifests }, ctx)
						: {
								...(await draftThreatModelStage(
									{
										...options,
										stage,
										targetIds: initial.includes(stage)
											? undefined
											: [
													...new Set([
														...(targets
															.find((target) => target.stage === stage)
															?.records.map(({ id }) => id) ?? []),
														...(stage === "S1" && changedSurveyStages.has("S1") ? [selected] : []),
													]),
												],
									},
									ctx,
								)),
								second: undefined,
							};
					saving = true;
					const capture = (workspace: ThreatModelWorkspace, completed: GeneratedStage) =>
						recordStageCompletion(workspace, {
							scopeId: selected,
							stage: completed,
							...((completed === "S1" || completed === "S2") && { inputsHash: currentFingerprints[completed] }),
							models: draft.models,
							piVersion: VERSION,
						});
					let checkpoint = capture(draft.first, stage);
					if (second && draft.second) {
						// Preserve each stage's exact records without exposing an intermediate CAS or receipt.
						checkpoint = capture({ ...checkpoint, records: draft.second.records }, second);
					}
					signal.throwIfAborted();
					stored = await saveCheckedWorkspace(owner, stored, checkpoint);
				} catch (error) {
					saveConflict = saving && isConflict(error);
					signal.throwIfAborted();
					// A round-limited stage keeps its validated drafts without completing, so Resume continues from them.
					if (!saving && error instanceof StageFailure && error.partial) {
						const records = error.partial.records;
						stored = await saveCheckedWorkspace(owner, stored, { ...stored.workspace, records }).catch(
							() => stored,
						);
					}
					const reason = saving
						? saveFailureCode(error)
						: error instanceof StageFailure
							? error.code
							: (draftError ?? "TM_STAGE_FAILED");
					display?.finish();
					publish({ kind: "stage-error", stage, reason });
					throw new StageGenerationError(`${label} · ${workspaceFailureGuidance(reason, error)}`);
				}
				// Validation alone is not completion. Only publish after the compare-and-swap save succeeds.
				display?.finish();
				display = undefined;
				publish({ kind: "stage-complete", stage, filesRead });
				if (second) {
					publish({ kind: "stage-complete", stage: second, filesRead: 0 });
					index++;
				}
			}
			signal.throwIfAborted();
			if (planned.length || initial.includes("S7")) {
				try {
					const ready = applyGitSurveyStamp(
						recordStageCompletion(stored.workspace, { scopeId: selected, stage: "S7", piVersion: VERSION }),
						head,
					);
					signal.throwIfAborted();
					stored = await saveCheckedWorkspace(owner, stored, ready);
				} catch (error) {
					saveConflict = isConflict(error);
					signal.throwIfAborted();
					throw new StageGenerationError(`S7 · ${workspaceFailureGuidance(saveFailureCode(error), error)}`);
				}
			}
			const refreshed = await checkFreshness(stored.workspace);
			signal.throwIfAborted();
			owner.freshness = checkedFreshness(stored, fingerprints, refreshed);
			const unchanged =
				surveyProbe.probe &&
				sameRepoProbe(surveyProbe.probe, await probeFilesystem(owner.root, surveyProbe.workspace, head, signal));
			owner.repoProbe = unchanged ? await probeFilesystem(owner.root, stored.workspace, head, signal) : undefined;
			return stored;
		} catch (error) {
			saveConflict ||= isConflict(error);
			if (signal.aborted) throw new GenerationCancelled();
			throw error;
		} finally {
			signal.removeEventListener("abort", restoreFocus);
			stopListening?.();
			display?.finish();
			restoreFocus();
			if (currentOperation === controller) currentOperation = undefined;
		}
	};

	const previewEdit = async (
		owner: SessionWorkspace,
		stored: StoredWorkspace,
		proposal: WorkspaceEditProposal,
		ctx: ExtensionContext,
		options: { actor: string; signal?: AbortSignal; isCurrent: () => boolean },
	): Promise<ChatToolStatus> => {
		const { actor, signal, isCurrent } = options;
		let declined = false;
		let unshowable = false;
		try {
			const next = await applyWorkspaceEdit(stored.workspace, proposal, {
				actor,
				authorize: async (candidate) => {
					if (signal?.aborted || active !== owner || !isActive(ctx) || !isCurrent()) {
						declined = true;
						return false;
					}
					const preview = approvalPreview("Approve this exact threat-model edit?", editPreviewFields(candidate));
					if (!preview) {
						unshowable = true;
						declined = true;
						return false;
					}
					const approved = await ctx.ui.select(preview, ["Decline", "Apply edit"], { signal });
					if (approved !== "Apply edit" || signal?.aborted || active !== owner || !isActive(ctx) || !isCurrent()) {
						declined = true;
						return false;
					}
					return true;
				},
			});
			if (signal?.aborted || active !== owner || !isActive(ctx) || !isCurrent()) return "declined";
			const saved = await saveCheckedWorkspace(owner, stored, next);
			showFocus(ctx, owner, saved);
			return "applied";
		} catch (error) {
			if (unshowable && active === owner && isActive(ctx)) {
				ctx.ui.notify(
					"This proposed edit cannot be shown exactly. Use a shorter proposal without sensitive text or unsupported controls.",
					"warning",
				);
			}
			if (declined) return "declined";
			if (!isConflict(error)) return "unavailable";
			showFocus(ctx, owner, undefined);
			return "conflict";
		}
	};

	registerThreatModelChatTools(pi, {
		async read(ctx) {
			if (!active || !isActive(ctx)) return undefined;
			const owner = active;
			const stored = await owner.store.load();
			if (!stored || active !== owner || !isActive(ctx)) return undefined;
			return {
				workspace: stored.workspace,
				queryContext: liveQueryContext(owner, stored),
			};
		},
		async request(action, ctx, signal) {
			if (
				!active ||
				!isActive(ctx) ||
				ctx.mode !== "tui" ||
				!ctx.hasUI ||
				commandRun ||
				currentOperation ||
				pending ||
				!chatRun ||
				signal?.aborted
			)
				return "unavailable";
			const owner = active;
			const run = chatRun;
			const stored = await owner.store.load();
			if (!stored || active !== owner || !isActive(ctx) || chatRun !== run || signal?.aborted) return "unavailable";
			if (action.kind === "edit") {
				// A contest the model words stays attributed to the model; an edit is recorded under the person who approves it.
				const actor = action.proposal.kind === "contest" ? modelActor : reviewerName(pi);
				return previewEdit(owner, stored, action.proposal, ctx, {
					actor,
					signal,
					isCurrent: () => chatRun === run,
				});
			}
			const liveFocusScopeId = resolveLiveScopeId(stored.workspace);
			const scopeId = action.scopeId ?? liveFocusScopeId;
			try {
				const { scope, children } = getScopeContext(stored.workspace, liveFocusScopeId);
				if (action.kind === "drill" && scope.id !== scopeId && !children.some(({ id }) => id === scopeId))
					return "unavailable";
				if (scopeId !== liveFocusScopeId) getScopeContext(stored.workspace, scopeId);
			} catch {
				return "unavailable";
			}
			if (!exactSanitizedText(scopeId, 200)) return "unavailable";
			const preview = approvalPreview("Approve this threat-model action after Pi finishes this turn?", [
				["Change", action.kind],
				["Scope", scopeId],
			]);
			if (!preview) return "unavailable";
			const choice = await ctx.ui.select(preview, ["Decline", "Approve"], { signal });
			if (choice !== "Approve" || signal?.aborted || active !== owner || !isActive(ctx) || chatRun !== run)
				return "declined";
			if (pending) return "unavailable";
			pending = { run, owner, token: stored.token, action, scopeId };
			return "queued";
		},
	});

	const exportModel = async (
		owner: SessionWorkspace,
		stored: StoredWorkspace,
		format: "md" | "html",
		ctx: ExtensionContext,
	): Promise<void> => {
		const path = await writeModelExport(owner, stored, format);
		if (active === owner && isActive(ctx)) ctx.ui.notify(`Threat model exported to ${path}`, "info");
	};

	const open = async (args: string, ctx: ExtensionContext): Promise<void> => {
		if (ctx.mode !== "tui" || !ctx.hasUI) {
			ctx.ui.notify("The threat-model workbench requires the interactive Pi terminal.", "warning");
			return;
		}
		if (commandRun || currentOperation || pending || !ctx.isIdle()) {
			ctx.ui.notify("Wait for the active Pi operation before opening the threat model.", "warning");
			return;
		}
		const [verb = "", argument, ...extra] = args.trim().split(/\s+/);
		if (
			extra.length ||
			!["", "drill", "regen", "export"].includes(verb) ||
			(verb !== "drill" && verb !== "export" && argument) ||
			(verb === "export" && argument && !["md", "html"].includes(argument))
		) {
			ctx.ui.notify(
				"Usage: /threat-model [drill [scope-id] | regen | export [md|html] | review <record-id> <action> [note] | resolve <contest-id> uphold|dismiss <note>]",
				"warning",
			);
			return;
		}
		const run = Symbol();
		const sessionId = ctx.sessionManager.getSessionId();
		const controller = new AbortController();
		commandRun = run;
		commandController = controller;
		const signal = ctx.signal ? AbortSignal.any([controller.signal, ctx.signal]) : controller.signal;
		const stillRunning = (current: SessionWorkspace): boolean =>
			commandRun === run && active === current && isActive(ctx) && !signal.aborted;
		let owner: SessionWorkspace | undefined;
		try {
			owner = await activate(ctx);
			if (!owner || !stillRunning(owner)) return;
			const handoff = verb === "" ? owner.handoff : undefined;
			if (verb !== "export") clearHandoff(owner, ctx);
			let stored = await owner.store.load();
			if (!stillRunning(owner)) return;
			showFocus(ctx, owner, stored);
			if (!stored && handoff) {
				ctx.ui.notify(
					"The saved threat model is no longer available. Run /threat-model again to create a new one.",
					"warning",
				);
				return;
			}
			if (!stored && verb === "export") {
				ctx.ui.notify("Create a threat model before exporting it.", "warning");
				return;
			}
			let resume = stored && handoff && stored.token === handoff.token ? handoff.state : undefined;
			const commandSurvey: { current?: SurveyContext } = {};
			if (!stored) {
				stored = await runGeneration(owner, undefined, undefined, "resume", ctx, signal, commandSurvey);
				if (!stillRunning(owner)) return;
			} else if (verb === "regen") {
				stored = await navigate(
					owner,
					stored,
					{ kind: "regenerate" },
					resolveLiveScopeId(stored.workspace),
					ctx,
					signal,
					commandSurvey,
				);
				if (!stillRunning(owner)) return;
			} else if (verb !== "export" && !resume) {
				stored = await runGeneration(owner, stored, undefined, "inspect", ctx, signal, commandSurvey);
				if (!stillRunning(owner)) return;
			}
			if (verb === "" && !resume) {
				const scopeId = resolveLiveScopeId(stored.workspace);
				if (nextStages(stored.workspace, scopeId).length && ctx.model) {
					const choice = await ctx.ui.select(
						"This scope has unfinished draft stages.",
						["Inspect the saved draft", "Resume generation"],
						{ signal },
					);
					if (!stillRunning(owner)) return;
					if (choice === "Resume generation") {
						stored = await runGeneration(owner, stored, scopeId, "resume", ctx, signal, commandSurvey);
						if (!stillRunning(owner)) return;
					} else if (!choice) return;
				}
			}
			if (verb === "export") {
				await exportModel(owner, stored, argument === "html" ? "html" : "md", ctx);
				return;
			}
			if (verb === "drill") {
				const { children } = getScopeContext(stored.workspace, resolveLiveScopeId(stored.workspace));
				const labels = children.map(
					({ id, title }, index) => `${index + 1}. ${terminalText(title)} (${terminalText(id)})`,
				);
				if (!children.length) {
					ctx.ui.notify("No nested scopes in the current view.", "info");
					return;
				}
				const choice = argument ?? (await ctx.ui.select("Drill into a child scope", labels, { signal }));
				if (!stillRunning(owner) || !choice) return;
				const child = children.find(({ id }, index) => choice === id || choice === labels[index]);
				if (!child) {
					ctx.ui.notify("Choose a child of the current scope.", "warning");
					return;
				}
				stored = await navigate(
					owner,
					stored,
					{ kind: "drill", scopeId: child.id },
					child.id,
					ctx,
					signal,
					commandSurvey,
				);
				if (!stillRunning(owner)) return;
			}
			// Do not reuse pre-inspector survey results for interactive actions triggered later.
			commandSurvey.current = undefined;
			let notice: string | undefined;
			while (stillRunning(owner)) {
				const result = await inspectThreatModel(
					ctx,
					stored.workspace,
					liveQueryContext(owner, stored),
					resume,
					notice,
				);
				if (!result || !stillRunning(owner)) return;
				resume = undefined;
				notice = undefined;
				if (result.action?.kind === "ask" || result.action?.kind === "export-html") {
					const current = await owner.store.load();
					if (!stillRunning(owner)) return;
					if (!current) {
						showFocus(ctx, owner, undefined);
						ctx.ui.notify("The saved threat model is no longer available.", "warning");
						return;
					}
					resume = result.action.state;
					if (current.token !== stored.token) {
						stored = current;
						showFocus(ctx, owner, stored);
						notice = "The model changed. Review the current records and try again.";
						continue;
					}
					if (result.action.kind === "export-html") {
						try {
							await exportModel(owner, stored, "html", ctx);
							if (!stillRunning(owner)) return;
							notice = "HTML exported to private Pi storage.";
						} catch (error) {
							if (stillRunning(owner)) showError(ctx, error);
							notice = "HTML export failed.";
						}
						continue;
					}
					const selected = resume.selection;
					const review = selected?.kind === "contest" || selected?.kind === "decision" ? selected : undefined;
					const chat = prepareThreatModelChat(result.action.focus, review);
					if (!chat || ctx.ui.getEditorText()) {
						notice = chat
							? "The chat editor already has a draft. It was not changed."
							: "This record's identifiers cannot be transferred safely.";
						continue;
					}
					const previousTools = pi.getActiveTools();
					owner.handoff = { state: resume, draft: chat.draft, token: stored.token, previousTools };
					pi.setActiveTools(
						previousTools.filter((name) => chatToolNames.has(name) || readOnlyBuiltinTools.has(name)),
					);
					ctx.ui.setWidget(chatAnchor, chat.anchor);
					ctx.ui.setEditorText(chat.draft);
					return;
				}
				if (!isDeepStrictEqual(stored.workspace.focus, result.focus)) {
					stored = await saveCheckedWorkspace(owner, stored, { ...stored.workspace, focus: result.focus });
					if (!stillRunning(owner)) return;
				}
				showFocus(ctx, owner, stored);
				if (!result.action) return;
				if (result.action.kind === "contest") {
					resume = result.action.state;
					const concern = (
						await ctx.ui.input("Describe the concern about this model record", undefined, { signal })
					)?.trim();
					if (!stillRunning(owner)) return;
					if (concern) {
						const status = await previewEdit(
							owner,
							stored,
							{ kind: "contest", scopeId: result.focus.scopeId, target: result.action.target, concern },
							ctx,
							{ actor: reviewerName(pi), signal, isCurrent: () => commandRun === run },
						);
						if (!stillRunning(owner)) return;
						if (status === "conflict") throw new Error("Workspace changed since it was loaded.");
						if (status === "unavailable") ctx.ui.notify("Could not record the contest.", "warning");
						stored = (await owner.store.load()) ?? stored;
						if (!stillRunning(owner)) return;
						showFocus(ctx, owner, stored);
					}
				} else if (result.action.kind === "review" || result.action.kind === "resolve") {
					resume = result.action.state;
					const action = await promptReview(result.action, result.focus.scopeId, ctx, signal);
					if (!stillRunning(owner) || !action) continue;
					const saved = await saveReview(owner, stored, action);
					if (!stillRunning(owner)) return;
					if (saved.kind === "saved") {
						stored = saved.stored;
						showFocus(ctx, owner, stored);
					}
					notice = saved.message;
				} else {
					if (result.action.kind === "regenerate") resume = result.action.state;
					const scopeId =
						result.action.kind === "drill" ? result.action.scopeId : resolveLiveScopeId(stored.workspace);
					stored = await navigate(owner, stored, result.action, scopeId, ctx, signal);
					if (!stillRunning(owner)) return;
				}
			}
		} catch (error) {
			if (commandRun === run && ctx.sessionManager.getSessionId() === sessionId && (!owner || active === owner)) {
				if (owner && isConflict(error)) showFocus(ctx, owner, undefined);
				showError(ctx, error);
			}
		} finally {
			if (commandRun === run) commandRun = undefined;
			if (commandController === controller) commandController = undefined;
		}
	};

	pi.registerFlag(feature, {
		description: "Open the defensive threat-model workbench",
		type: "boolean",
		default: false,
	});
	/** Ask the person for the note a review action records; undefined when they cancel. */
	const promptReview = async (
		action: Extract<InspectorResult["action"], { kind: "review" | "resolve" }>,
		scopeId: string,
		ctx: ExtensionContext,
		signal: AbortSignal,
	): Promise<ReviewAction | undefined> => {
		if (action.kind === "resolve") {
			const choice = await ctx.ui.select("Resolve this contest", Object.keys(resolutionChoices), { signal });
			if (!choice) return undefined;
			const resolution = resolutionChoices[choice];
			const why = `Why is this contest ${resolution === "uphold" ? "upheld" : "dismissed"}?`;
			const note = await ctx.ui.input(why, undefined, { signal });
			return note === undefined ? undefined : { kind: "resolve", contestId: action.contestId, resolution, note };
		}
		const { review, target } = action;
		const note = await ctx.ui.input(reviewPrompts[review], undefined, { signal });
		return note === undefined ? undefined : { kind: review, scopeId, target, note };
	};

	/** Append one human review under the local reviewer's name; a refused action changes nothing. */
	const saveReview = async (
		owner: SessionWorkspace,
		stored: StoredWorkspace,
		action: ReviewAction,
	): Promise<{ kind: "saved"; stored: StoredWorkspace; message: string } | { kind: "refused"; message: string }> => {
		const reviewer = reviewerName(pi);
		let next: ThreatModelWorkspace;
		try {
			next = recordReviewAction(stored.workspace, action, { name: reviewer });
		} catch (error) {
			// recordReviewAction throws fixed messages (missing note, unknown target, resolved contest), never record text.
			return { kind: "refused", message: error instanceof Error ? error.message : "The review was not recorded." };
		}
		const saved = await saveCheckedWorkspace(owner, stored, next);
		return { kind: "saved", stored: saved, message: `${reviewedLabels[action.kind]} by ${terminalText(reviewer)}.` };
	};

	/** `/threat-model review|resolve` records a human review without the inspector, so it also works outside the TUI. */
	const reviewCommand = async (args: string, ctx: ExtensionContext): Promise<void> => {
		const command = parseReviewCommand(args);
		if (!command) {
			ctx.ui.notify(reviewUsage, "warning");
			return;
		}
		if (commandRun || currentOperation || pending || !ctx.isIdle()) {
			ctx.ui.notify("Wait for the active Pi operation before reviewing the threat model.", "warning");
			return;
		}
		const run = Symbol();
		commandRun = run;
		try {
			const owner = await activate(ctx);
			const current = () => commandRun === run && owner !== undefined && active === owner && isActive(ctx);
			if (!owner || !current()) return;
			const stored = await owner.store.load();
			if (!current()) return;
			if (!stored) {
				ctx.ui.notify("Create a threat model before reviewing it.", "warning");
				return;
			}
			const action = commandReviewAction(stored.workspace, command);
			if (action.kind === "unresolved") {
				ctx.ui.notify(`Threat model: ${action.message}`, "warning");
				return;
			}
			const saved = await saveReview(owner, stored, action);
			if (!current()) return;
			if (saved.kind === "saved") showFocus(ctx, owner, saved.stored);
			ctx.ui.notify(`Threat model: ${saved.message}`, saved.kind === "saved" ? "info" : "warning");
		} catch (error) {
			if (commandRun === run) showError(ctx, error);
		} finally {
			if (commandRun === run) commandRun = undefined;
		}
	};

	pi.registerCommand(feature, {
		description: "Inspect defensive architecture, drill into a scope, regenerate, export, or record a review",
		handler: (args, ctx) => (/^\s*(review|resolve)(\s|$)/u.test(args) ? reviewCommand(args, ctx) : open(args, ctx)),
	});
	registerThreatModelStageRenderer(pi);
	pi.on("session_start", async (event, ctx) => {
		if (event.reason === "reload" || !isActive(ctx)) reset(ctx);
		if (event.reason === "startup" && pi.getFlag(feature) === true) await open("", ctx);
	});
	pi.on("session_shutdown", (_event, ctx) => reset(ctx));
	pi.on("session_tree", (event, ctx) => {
		if (active && isActive(ctx) && event.newLeafId !== event.oldLeafId) clearHandoff(active, ctx);
	});
	pi.on("agent_settled", () => {
		pending = undefined;
		chatRun = undefined;
	});
	// Handoff chat keeps read-only built-ins, which otherwise accept absolute and `~` paths. Repository text can steer
	// the model, so those calls stay inside the project, off secret-looking paths, and their output is redacted.
	const containedCalls = new Map<string, ContainedCall>();
	pi.on("tool_call", async (event, ctx) => {
		const owner = active;
		if (!owner?.handoff || !isActive(ctx) || !readOnlyBuiltinTools.has(event.toolName)) return;
		const contained = await containReadOnlyCall(owner.root, event, ctx.cwd);
		if (contained.kind === "blocked") return { block: true, reason: contained.reason };
		containedCalls.set(event.toolCallId, contained);
	});
	pi.on("tool_result", (event) => {
		const contained = containedCalls.get(event.toolCallId);
		if (!contained) return;
		containedCalls.delete(event.toolCallId);
		return { content: redactContainedResult(event, contained) };
	});
	pi.on("agent_before_settle", async (event, ctx) => {
		const request = pending;
		pending = undefined;
		if (
			!request ||
			request.run !== chatRun ||
			request.owner !== active ||
			!isActive(ctx) ||
			event.outcome !== "completed"
		)
			return;
		const controller = new AbortController();
		const runSignal = ctx.signal;
		const signal = runSignal ? AbortSignal.any([runSignal, controller.signal]) : controller.signal;
		const canNotify = () => request.run === chatRun && request.owner === active && isActive(ctx);
		if (signal.aborted) {
			if (canNotify()) showError(ctx, new GenerationCancelled());
			return;
		}
		// The attempt signal can be absent between attempts. Keep Escape active
		// while this approved request reloads the document as well as during drafting.
		const stopListening = ctx.ui.onTerminalInput((input) => {
			if (!getKeybindings().matches(input, "app.interrupt")) return;
			controller.abort();
			return { consume: true };
		});
		try {
			const stored = await request.owner.store.load();
			if (!canNotify()) return;
			if (signal.aborted) {
				showError(ctx, new GenerationCancelled());
				return;
			}
			if (!stored || stored.token !== request.token) throw new Error("Workspace changed since it was loaded.");
			clearHandoff(request.owner, ctx);
			await navigate(request.owner, stored, request.action, request.scopeId, ctx, signal);
			if (!canNotify()) return;
			if (signal.aborted) {
				showError(ctx, new GenerationCancelled());
				return;
			}
			ctx.ui.notify("Threat-model action completed. Open /threat-model to review it.", "info");
		} catch (error) {
			if (canNotify()) {
				if (isConflict(error)) showFocus(ctx, request.owner, undefined);
				showError(ctx, signal.aborted ? new GenerationCancelled() : error);
			}
		} finally {
			stopListening();
		}
	});
	pi.on("before_agent_start", async (event, ctx) => {
		// Unlike agent_start, this runs once per native run, not per low-level retry.
		chatRun = Symbol();
		pending = undefined;
		if (!active || !isActive(ctx)) return;
		const owner = active;
		if (owner.handoff) {
			await gateProjectInstructions(owner, event, ctx);
			if (active !== owner || !isActive(ctx)) return;
		}
		if (owner.handoff && !owner.handoff.groundingSkipped) {
			// Keep the return position, but only the submitted draft supplies its coordinates on Turn 1.
			owner.handoff.groundingSkipped = true;
			ctx.ui.setWidget(chatAnchor, undefined);
			return;
		}
		const saved = await owner.store.load().catch(() => undefined);
		if (active !== owner || !isActive(ctx)) return;
		if (!currentOperation) showFocus(ctx, owner, saved);
		if (saved) {
			const focus = resolveThreatModelFocus(saved.workspace);
			const stages = focusedPendingStages(owner, saved, focus.scopeId);
			return { systemPrompt: `${event.systemPrompt}\n\n${renderFocusGrounding(saved.workspace, stages)}` };
		}
	});
}

const modelActor = "Pi (model)";

/**
 * The person reviewing: the `threatModel.reviewer` setting, else the local OS account name. Never a name a model
 * supplies.
 */
function reviewerName(pi: ExtensionAPI): string {
	// Settings files are not validated on load; an out-of-range value falls back to the OS account name.
	const configured = pi.getSettings().threatModel?.reviewer;
	const name = typeof configured === "string" ? configured.trim() : "";
	if (name && name.length <= 256) return name;
	try {
		const { username } = userInfo();
		if (username.trim()) return username;
	} catch {
		// userInfo() throws when the account has no passwd entry, as in some containers.
	}
	return "local user";
}

type RecordReview = Exclude<ReviewAction["kind"], "resolve">;

const reviewPrompts: Record<RecordReview, string> = {
	accept: "Accept this record. Optional note (Enter to skip)",
	defer: "Defer this record. Optional reason (Enter to skip)",
	reject: "Reject this record. Reason (required)",
	revise: "Request a revision. What should change? (required)",
};
const resolutionChoices: Record<string, "uphold" | "dismiss"> = {
	"Dismiss: the record stands as drafted": "dismiss",
	"Uphold: the record needs a revision": "uphold",
};
const reviewedLabels: Record<ReviewAction["kind"], string> = {
	accept: "Accepted",
	reject: "Rejected",
	defer: "Deferred",
	revise: "Revision requested",
	resolve: "Contest resolved",
};
const reviewUsage =
	"Usage: /threat-model review <record-id> accept|reject|defer|revise [note] or /threat-model resolve <contest-id> uphold|dismiss <note>";

type ReviewCommand =
	| { kind: "review"; reference: string; review: RecordReview; note: string }
	| { kind: "resolve"; contestId: string; resolution: "uphold" | "dismiss"; note: string };

// Command text is user input: words outside the decided actions are a usage error.
function parseReviewCommand(args: string): ReviewCommand | undefined {
	const match = /^(review|resolve)\s+(\S+)\s+(\S+)(?:\s+([\s\S]*))?$/u.exec(args.trim());
	if (!match) return undefined;
	const [, verb, id, choice, note = ""] = match;
	if (verb === "resolve") {
		return choice === "uphold" || choice === "dismiss"
			? { kind: "resolve", contestId: id, resolution: choice, note }
			: undefined;
	}
	return choice === "accept" || choice === "reject" || choice === "defer" || choice === "revise"
		? { kind: "review", reference: id, review: choice, note }
		: undefined;
}

function commandReviewAction(
	workspace: ThreatModelWorkspace,
	command: ReviewCommand,
): ReviewAction | { kind: "unresolved"; message: string } {
	if (command.kind === "resolve") return command;
	const targets = findReviewTargets(workspace.records, command.reference);
	if (targets.length !== 1) {
		const message = targets.length
			? "Several records have this ID. Use <kind>:<id>, for example scenario:<id>."
			: "No record has this ID.";
		return { kind: "unresolved", message };
	}
	const [target] = targets;
	const scopeId = recordOwnerScopeId(workspace.records, target, resolveLiveScopeId(workspace));
	return { kind: command.review, scopeId, target, note: command.note };
}

async function privateWorkspaceDirectory(root: string): Promise<string> {
	const configured = getAgentDir();
	if (!isAbsolute(configured)) throw new Error("Threat-model storage requires an absolute Pi agent directory.");
	// Avoid mkdir inside the target, including through an alias to an existing project directory.
	let existing = resolve(configured);
	const tail: string[] = [];
	for (;;) {
		try {
			existing = await realpath(existing);
			break;
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
			const parent = resolve(existing, "..");
			if (parent === existing) throw error;
			tail.unshift(relative(parent, existing));
			existing = parent;
		}
	}
	const directory = join(existing, ...tail, "threat-model");
	if (inside(root, directory)) throw new Error("Threat-model storage must remain outside the surveyed project.");
	await mkdir(directory, { recursive: true, mode: 0o700 });
	await assertPrivateDirectory(root, directory);
	return directory;
}

async function assertPrivateDirectory(root: string, directory: string): Promise<void> {
	const entry = await lstat(directory);
	const uid = process.getuid?.();
	if (
		!entry.isDirectory() ||
		(await realpath(directory)) !== directory ||
		inside(root, directory) ||
		(uid !== undefined && (entry.uid !== uid || (entry.mode & 0o077) !== 0))
	) {
		throw new Error("Threat-model storage must be a private Pi directory outside the surveyed project.");
	}
}

function inside(root: string, path: string): boolean {
	const location = relative(root, path);
	return location !== ".." && !location.startsWith(`..${sep}`) && !isAbsolute(location);
}

/** A handoff read-only call that passed containment. A directory grep names matches relative to `directory`. */
interface ContainedCall {
	kind: "allowed";
	tool: string;
	directory?: string;
}

const unavailablePath = "Threat-model chat reads only existing paths inside the project, never Pi's own files.";
const secretPath =
	"Threat-model chat does not read secret-looking paths such as .env files, keys, or credential stores.";

/**
 * Resolve a read-only built-in's path as the tool would (`~`, absolute, relative), realpath it so `..` and symlinks
 * cannot leave the project, check it with the threat-model source-path guard, then pin the call to that canonical path.
 */
async function containReadOnlyCall(
	root: string,
	event: ToolCallEvent,
	cwd: string,
): Promise<ContainedCall | { kind: "blocked"; reason: string }> {
	const input = isToolCallEventType("read", event)
		? event.input
		: isToolCallEventType("grep", event) || isToolCallEventType("find", event) || isToolCallEventType("ls", event)
			? event.input
			: undefined;
	if (!input) return { kind: "blocked", reason: unavailablePath };
	const requested = input.path ?? ".";
	const resolved =
		event.toolName === "read" ? await resolveReadPathAsync(requested, cwd) : resolveToCwd(requested, cwd);
	let canonical: string;
	let directory: boolean;
	try {
		canonical = await realpath(resolved);
		directory = (await stat(canonical)).isDirectory();
	} catch {
		return { kind: "blocked", reason: unavailablePath };
	}
	const agentDir = await realpath(getAgentDir()).catch(() => resolve(getAgentDir()));
	if (!inside(root, canonical) || inside(agentDir, canonical)) return { kind: "blocked", reason: unavailablePath };
	// Check the name the model asked for as well as the target, so a link cannot rename a secret either way.
	for (const [base, path] of [
		[root, canonical],
		[resolve(cwd), resolved],
	]) {
		if (!inside(base, path)) continue;
		const location = relative(base, path).split(sep).join("/");
		if (location && !(directory ? isWorkspaceSourceDirectory(location) : isWorkspaceSourcePath(location))) {
			return { kind: "blocked", reason: secretPath };
		}
	}
	input.path = canonical;
	return {
		kind: "allowed",
		tool: event.toolName,
		directory: directory ? relative(root, canonical).split(sep).join("/") : undefined,
	};
}

const redactSecrets = createSecretRedactor();
const grepLinePath = /^(.+?)(?::\d+: |-\d+- )/;

/** Redact secrets in a contained call's text output; a directory grep also drops lines from secret-looking files. */
function redactContainedResult(event: ToolResultEvent, contained: ContainedCall): ToolResultEvent["content"] {
	return event.content.map((part) => {
		if (part.type !== "text") return part;
		const { directory } = contained;
		const text =
			contained.tool === "grep" && directory !== undefined
				? part.text
						.split("\n")
						.filter((line) => {
							const path = grepLinePath.exec(line)?.[1];
							return path === undefined || isWorkspaceSourcePath(directory ? `${directory}/${path}` : path);
						})
						.join("\n")
				: part.text;
		return { ...part, text: redactSecrets(text) ?? "[Output omitted: too large to check for secrets.]" };
	});
}

/**
 * Context files such as AGENTS.md load whatever the project trust, and the repository supplies them. Handoff chat keeps
 * them only after the user confirms for this project in this session; without a UI they are withheld. Analysis mode
 * loads no context files, so it never asks.
 */
async function gateProjectInstructions(
	owner: SessionWorkspace,
	event: BeforeAgentStartEvent,
	ctx: ExtensionContext,
): Promise<void> {
	const agentDir = resolve(getAgentDir());
	const { contextFiles } = event.systemPromptOptions;
	const projectFiles = contextFiles.filter(({ path }) => !inside(agentDir, resolve(path)));
	if (!projectFiles.length || owner.projectInstructions === "allowed") return;
	if (owner.projectInstructions === undefined && ctx.hasUI) {
		const allowed = await ctx.ui.confirm(
			"Use this project's instruction files in threat-model chat?",
			[
				"These files come from the repository and can steer the model:",
				...projectFiles.map(({ path }) => `  ${terminalText(path)}`),
				"Decline to leave them out of threat-model chat for this session.",
			].join("\n"),
		);
		owner.projectInstructions = allowed ? "allowed" : "withheld";
		if (allowed) return;
	}
	event.systemPromptOptions.contextFiles = contextFiles.filter((file) => !projectFiles.includes(file));
}

function seedWorkspace(
	graph: FlowGraph,
	manifests: Awaited<ReturnType<typeof scanWorkspaceManifests>>,
	sourceHashes: ReadonlyMap<string, string>,
): ThreatModelWorkspace {
	const { rootScopeId, scopes, trustZones, dataFlows, evidence, warnings } = adaptFlowGraph(graph, manifests, {
		sourceHashes,
	});
	return {
		version: 1,
		flowGraph: {
			...graph,
			warnings: [
				...warnings,
				"Model coverage is partial and reflects only bounded static review. A missing observation does not establish absence.",
			],
		},
		rootScopeId,
		focus: { scopeId: rootScopeId, stage: "S1" },
		completions: [],
		records: {
			scopes,
			trustZones,
			dataFlows,
			evidence,
			objectives: [],
			scenarios: [],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			contests: [],
			decisions: [],
		},
	};
}

function nextStages(workspace: ThreatModelWorkspace, scopeId: string): StageId[] {
	const completed = completedStagesForScope(workspace, scopeId);
	return [...stages, "S7" as const].filter((stage) => !completed.has(stage));
}

async function writeModelExport(
	owner: SessionWorkspace,
	stored: StoredWorkspace,
	format: "md" | "html",
): Promise<string> {
	await assertPrivateDirectory(owner.root, owner.directory);
	const path = join(owner.directory, `${owner.key}-${randomUUID()}.${format}`);
	const { workspace } = stored;
	// Reuse the last survey's check while the tree is unchanged; otherwise (`/threat-model export` after edits, or
	// without a survey this session) compare cited sources with their recorded hashes now.
	const checked = matchingFreshness(owner, stored);
	const unchanged =
		checked && owner.repoProbe && sameRepoProbe(owner.repoProbe, await probeRepo(owner.root, workspace));
	const evidenceFreshness = unchanged
		? checked.evidence
		: (await checkWorkspaceFreshness(workspace, { root: owner.root })).evidence;
	const output =
		format === "html"
			? exportThreatModelHtml(workspace, { evidenceFreshness })
			: exportThreatModelMarkdown(workspace, { evidenceFreshness });
	await writeFile(path, output, { flag: "wx", mode: 0o600 });
	return terminalText(path);
}

function terminalText(value: string): string {
	return value.replace(terminalUnsafeChars, " ");
}

type EditPreviewField = readonly [label: string, value: readonly string[] | string];

function editPreviewFields(proposal: WorkspaceEditProposal): EditPreviewField[] {
	const fields: EditPreviewField[] = [
		["Change", proposal.kind],
		["Scope", proposal.scopeId],
	];
	if (proposal.kind === "contest") {
		fields.push(["Target", proposal.target.id], ["Target kind", proposal.target.kind]);
		if (proposal.evidenceIds !== undefined) fields.push(["Evidence IDs", proposal.evidenceIds]);
		fields.push(["Reason", proposal.concern]);
		return fields;
	}
	fields.push(["Target", proposal.id]);
	const reason: EditPreviewField = ["Reason", proposal.reason];
	switch (proposal.kind) {
		case "objective":
		case "scope":
			return [...fields, ["Title", proposal.title], ["Description", proposal.description], reason];
		case "trust-zone":
			return [...fields, ["Title", proposal.title], ["Trust assumptions", proposal.trustAssumptions], reason];
		case "data-flow":
			return [...fields, ["Title", proposal.title], ["Data categories", proposal.dataCategories], reason];
		case "scenario":
			return [
				...fields,
				["Title", proposal.title],
				["Concern", proposal.concern],
				["Architectural assumptions", proposal.architecturalAssumptions],
				reason,
			];
		case "control-observation":
			return [...fields, ["State", proposal.state], ["Rationale", proposal.rationale], reason];
		case "impact-assessment":
			return [...fields, ["Level", proposal.level], ["Consequence", proposal.consequence], reason];
		case "mitigation-priority":
			return [
				...fields,
				["Recommendation", proposal.recommendation],
				["Priority", proposal.priority],
				["Rationale", proposal.rationale],
				reason,
			];
	}
}

function exactSanitizedText(raw: string, maxBytes: number): string | undefined {
	const sanitized = sanitizeToolResult(raw, { maxBytes });
	return !sanitized.truncated && unwrapUntrustedPayload(sanitized) === raw ? sanitized.text : undefined;
}

function approvalPreview(question: string, fields: EditPreviewField[]): string | undefined {
	const maxBytes = 1_200;
	const lines: string[] = [];
	for (const [label, value] of fields) {
		const items = typeof value === "string" ? [value] : value;
		// Validate raw leaves before JSON escaping can hide controls or change a redaction match.
		if (
			items.some(
				(item) =>
					/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(item.replace(/[\n\t]/g, "")) || !exactSanitizedText(item, maxBytes),
			)
		)
			return undefined;
		// Make significant whitespace visible without replacing ordinary word spacing in prose.
		const encoded = items.map((item) =>
			JSON.stringify(item).replace(/((?<=^") +| +(?="$)| {2,}|[^\S ])/gu, (spaces) =>
				[...spaces].map((char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""),
			),
		);
		lines.push(`${label}: ${typeof value === "string" ? encoded[0] : `[${encoded.join(",")}]`}`);
	}
	const preview = exactSanitizedText(lines.join("\n"), maxBytes);
	if (!preview) return undefined;
	const title = `${question}\n${preview}`;
	return Buffer.byteLength(title) <= maxBytes ? title : undefined;
}

function resolveLiveScopeId(workspace: ThreatModelWorkspace): string {
	const focused = resolveThreatModelFocus(workspace).scopeId;
	return workspace.records.scopes.some(({ id }) => id === focused) ? focused : workspace.rootScopeId;
}

function withCurrentRevision(graph: FlowGraph, head: GitMetadata | undefined): FlowGraph {
	return head?.gitCommit === undefined
		? graph
		: { ...graph, project: { ...graph.project, gitCommit: head.gitCommit } };
}

function applyGitSurveyStamp(workspace: ThreatModelWorkspace, head: GitMetadata | undefined): ThreatModelWorkspace {
	if (!head) return workspace;
	const { gitCommit, ...project } = workspace.flowGraph.project;
	// Git files alone cannot rule out uncommitted changes, so a survey never certifies a commit.
	if (gitCommit === undefined && project.gitBranch === head.gitBranch) return workspace;
	return { ...workspace, flowGraph: { ...workspace.flowGraph, project: { ...project, gitBranch: head.gitBranch } } };
}

function sameRepoProbe(a: RepoProbe | undefined, b: RepoProbe | undefined): boolean {
	return (
		a !== undefined &&
		b !== undefined &&
		a.digest === b.digest &&
		a.git?.gitCommit === b.git?.gitCommit &&
		a.git?.gitBranch === b.git?.gitBranch
	);
}

async function probeRepo(
	root: string,
	workspace: ThreatModelWorkspace,
	signal?: AbortSignal,
): Promise<RepoProbe | undefined> {
	return probeFilesystem(root, workspace, await readGitMetadata(root), signal);
}

async function statPathDigest(
	root: string,
	paths: readonly string[],
	prefix: string,
	signal?: AbortSignal,
): Promise<string> {
	const results = new Array<string>(paths.length);
	let index = 0;
	const workers = Math.min(64, paths.length);
	await Promise.all(
		Array.from({ length: workers }, async () => {
			while (index < paths.length) {
				signal?.throwIfAborted();
				const current = index++;
				const rel = paths[current];
				try {
					const info = await lstat(rel ? join(root, rel) : root, { bigint: true });
					results[current] =
						`${rel}\0${info.dev}:${info.ino}:${info.mode}:${info.size}:${info.mtimeNs}:${info.ctimeNs}`;
				} catch (error) {
					if ((error as NodeJS.ErrnoException).code === "ENOENT") {
						results[current] = `${rel}\0missing`;
					} else {
						results[current] = `${rel}\0error`;
					}
				}
			}
		}),
	);
	signal?.throwIfAborted();
	const hash = createHash("sha256");
	hash.update(prefix);
	for (const row of results) {
		hash.update("\n");
		hash.update(row);
	}
	return hash.digest("hex");
}

async function probeFilesystem(
	root: string,
	workspace: ThreatModelWorkspace,
	git: GitMetadata | undefined,
	signal?: AbortSignal,
): Promise<RepoProbe | undefined> {
	try {
		signal?.throwIfAborted();
		const topEntries = await readdir(root, { withFileTypes: true });
		if (topEntries.length > 512) return undefined;
		const paths = new Set<string>([""]);
		const topNames: string[] = [];
		for (const entry of topEntries) {
			topNames.push(entry.name);
			if (entry.isDirectory() && !entry.name.startsWith(".") && !probeExcludedDirs.has(entry.name.toLowerCase())) {
				paths.add(entry.name);
			}
		}
		topNames.sort();
		const addFileWithDirs = (relPath: string): void => {
			if (!relPath || isAbsolute(relPath) || relPath.startsWith("..") || relPath.includes("\\")) return;
			paths.add(relPath);
			let slash = relPath.indexOf("/");
			while (slash !== -1) {
				paths.add(relPath.slice(0, slash));
				slash = relPath.indexOf("/", slash + 1);
			}
		};
		for (const file of workspace.flowGraph.files) addFileWithDirs(file.path);
		for (const { provenance } of workspace.records.evidence) {
			if (provenance.kind === "source") addFileWithDirs(provenance.file);
		}
		if (paths.size > 20_000) return undefined;
		const sorted = [...paths].sort();
		const digest = await statPathDigest(root, sorted, `fs\0${topNames.join("\0")}`, signal);
		return { digest, git };
	} catch (error) {
		if (signal?.aborted) throw error;
		return undefined;
	}
}

function checkedFreshness(
	stored: StoredWorkspace,
	fingerprints: NonNullable<WorkspaceFreshnessOptions["surveyFingerprints"]> | undefined,
	report: WorkspaceFreshnessReport,
): NonNullable<SessionWorkspace["freshness"]> {
	const { workspace } = stored;
	const savedSurvey = recordedSurveyFingerprints(workspace);
	const regeneration = new Map<string, Set<StageId>>();
	const staleReviewScopes = new Set<string>();
	for (const { scopeId, stage, action } of report.regenerationTargets) {
		if (action === "review") {
			staleReviewScopes.add(scopeId);
			continue;
		}
		const scheduled = regeneration.get(scopeId) ?? new Set<StageId>();
		scheduled.add(stage);
		regeneration.set(scopeId, scheduled);
	}
	const pendingStages = workspace.records.scopes.map(({ id: scopeId }) => {
		const unfinished = nextStages(workspace, scopeId);
		const survey = fingerprints?.get(scopeId);
		const scheduled = regeneration.get(scopeId);
		return {
			scopeId,
			stages: [...stages, "S7" as const].filter(
				(stage) =>
					unfinished.includes(stage) ||
					scheduled?.has(stage) ||
					((stage === "S1" || stage === "S2") && survey && survey[stage] !== savedSurvey.get(scopeId)?.[stage]),
			),
		};
	});
	return { token: stored.token, evidence: report.evidence, pendingStages, staleReviewScopes };
}

function matchingFreshness(owner: SessionWorkspace, stored: StoredWorkspace): SessionWorkspace["freshness"] {
	return owner.freshness?.token === stored.token ? owner.freshness : undefined;
}

function focusedPendingStages(owner: SessionWorkspace, stored: StoredWorkspace, scopeId: string): readonly StageId[] {
	return matchingFreshness(owner, stored)?.pendingStages?.find((row) => row.scopeId === scopeId)?.stages ?? [];
}

const focusViews: Record<StageId, string> = {
	S1: "Scopes",
	S2: "DFD",
	S3: "Scenarios",
	S4: "Scenarios",
	S5: "Mitigations",
	S6: "Mitigations",
	S7: "Decisions",
};

function focusStatus(owner: SessionWorkspace, stored: StoredWorkspace): string {
	const { scopeId, stage, record } = resolveThreatModelFocus(stored.workspace);
	const sanitized = sanitizeToolResult(record?.id ?? scopeId, { maxBytes: 24 });
	const display = terminalText(unwrapUntrustedPayload(sanitized));
	const target = (display.trim() || "[hidden]") + (sanitized.truncated ? "…" : "");
	const label = `TM · ${focusViews[stage]} · ${target}`;
	const { contests, decisions } = stored.workspace.records;
	// As with focus grounding, omit review posture above the bounded review budget.
	if (contests.length && contests.length + decisions.length <= 5_000) {
		const matches = (item: (typeof contests)[number] | (typeof decisions)[number]) =>
			item.scopeId === scopeId && (!record || (item.target.kind === record.kind && item.target.id === record.id));
		if (summarizeContestReview(contests.filter(matches), decisions.filter(matches)).openContestIds.length)
			return `${label} · contested`;
	}
	if (focusedPendingStages(owner, stored, scopeId).length) return `${label} · pending`;
	if (matchingFreshness(owner, stored)?.staleReviewScopes?.has(scopeId)) return `${label} · stale`;
	return label;
}

function liveQueryContext(owner: SessionWorkspace, stored: StoredWorkspace): WorkspaceQueryContext {
	const freshness = matchingFreshness(owner, stored);
	return {
		confirmedMitigationIds: listRecordedWorkspaceOverrides(stored.workspace)
			.filter(({ kind }) => kind === "mitigation-priority")
			.map(({ id }) => id),
		evidenceFreshness: freshness?.evidence,
		pendingStages: freshness?.pendingStages,
	};
}

async function saveCheckedWorkspace(
	owner: SessionWorkspace,
	before: StoredWorkspace,
	workspace: ThreatModelWorkspace,
): Promise<StoredWorkspace> {
	const saved = await owner.store.save(workspace, before.token);
	const checked = owner.freshness;
	if (checked?.token !== before.token || saved.token === before.token) return saved;

	const sameContentRef =
		before.workspace.version === workspace.version &&
		before.workspace.rootScopeId === workspace.rootScopeId &&
		before.workspace.flowGraph === workspace.flowGraph &&
		before.workspace.records === workspace.records &&
		before.workspace.completions === workspace.completions;
	if (sameContentRef) {
		owner.freshness = { ...checked, token: saved.token };
		return saved;
	}
	const { focus: beforeFocus, ...beforeContent } = before.workspace;
	const { focus: afterFocus, ...afterContent } = saved.workspace;
	if (!isDeepStrictEqual(beforeFocus, afterFocus) && isDeepStrictEqual(beforeContent, afterContent)) {
		owner.freshness = { ...checked, token: saved.token };
		return saved;
	}

	const previous = new Map(before.workspace.records.evidence.map(({ id, provenance }) => [id, provenance]));
	const beforeGraph = withoutGraphExcerpts(before.workspace.flowGraph);
	const afterGraph = withoutGraphExcerpts(saved.workspace.flowGraph);
	const beforeNodes = new Map(beforeGraph.nodes.map((node) => [node.id, node]));
	const beforeEdges = new Map(beforeGraph.edges.map((edge) => [edge.id, edge]));
	const afterNodes = new Map(afterGraph.nodes.map((node) => [node.id, node]));
	const afterEdges = new Map(afterGraph.edges.map((edge) => [edge.id, edge]));
	const unchanged = new Set<string>();
	const dependents = new Map<string, string[]>();
	const newAttributed: EvidenceFreshness[] = [];
	for (const { id, provenance } of saved.workspace.records.evidence) {
		if (provenance.kind === "inference") {
			for (const basis of provenance.basisEvidenceIds) {
				const linked = dependents.get(basis) ?? [];
				linked.push(id);
				dependents.set(basis, linked);
			}
		}
		if (!previous.has(id) && (provenance.kind === "stakeholder" || provenance.kind === "documentation")) {
			newAttributed.push({ evidenceId: id, status: "attributed" });
			continue;
		}
		if (!isDeepStrictEqual(previous.get(id), provenance)) continue;
		if (
			provenance.kind === "flow-graph" &&
			(provenance.nodeIds.some((ref) => !isDeepStrictEqual(beforeNodes.get(ref), afterNodes.get(ref))) ||
				provenance.edgeIds.some((ref) => !isDeepStrictEqual(beforeEdges.get(ref), afterEdges.get(ref))))
		)
			continue;
		unchanged.add(id);
	}
	// An unchanged inference may depend on changed evidence. Propagate invalidation
	// through the reverse links, including any inference cycles, without reading source.
	const invalidated = [...previous.keys()].filter((id) => !unchanged.has(id));
	for (const id of invalidated) {
		for (const dependent of dependents.get(id) ?? []) {
			if (unchanged.delete(dependent)) invalidated.push(dependent);
		}
	}
	const evidence = [...checked.evidence.filter(({ evidenceId }) => unchanged.has(evidenceId)), ...newAttributed];
	const scopeIds = new Set(saved.workspace.records.scopes.map(({ id }) => id));
	const beforeScopeIds = new Set(before.workspace.records.scopes.map(({ id }) => id));
	const staleReviewScopes = checked.staleReviewScopes
		? new Set([...checked.staleReviewScopes].filter((id) => scopeIds.has(id)))
		: undefined;
	if (staleReviewScopes) {
		const evidenceStatus = new Map(evidence.map(({ evidenceId, status }) => [evidenceId, status]));
		const addedReviews = [
			...saved.workspace.records.contests.slice(before.workspace.records.contests.length),
			...saved.workspace.records.decisions.slice(before.workspace.records.decisions.length),
		];
		for (const review of addedReviews) {
			if (
				scopeIds.has(review.scopeId) &&
				review.evidenceIds.some((id) => {
					const status = evidenceStatus.get(id);
					return status === "stale" || status === "unavailable";
				})
			) {
				staleReviewScopes.add(review.scopeId);
			}
		}
	}
	const beforePending = new Map(checked.pendingStages?.map((row) => [row.scopeId, new Set(row.stages)]));
	const newlySaved = new Set(
		saved.workspace.completions
			.slice(before.workspace.completions.length)
			.map(({ scopeId, stage }) => JSON.stringify([scopeId, stage])),
	);
	const pendingStages = checked.pendingStages
		? saved.workspace.records.scopes.map(({ id: scopeId }) => {
				const unfinished = new Set(nextStages(saved.workspace, scopeId));
				const priorUnfinished = beforeScopeIds.has(scopeId)
					? new Set(nextStages(before.workspace, scopeId))
					: undefined;
				const priorPending = beforePending.get(scopeId);
				return {
					scopeId,
					stages: [...stages, "S7" as const].filter((stage) => {
						if (unfinished.has(stage)) return true;
						if (!priorPending?.has(stage)) return false;
						if (priorUnfinished?.has(stage)) return false;
						return !newlySaved.has(JSON.stringify([scopeId, stage]));
					}),
				};
			})
		: undefined;
	owner.freshness = {
		token: saved.token,
		evidence,
		pendingStages,
		staleReviewScopes,
	};
	return saved;
}

function saveFailureCode(error: unknown): SaveFailureCode {
	return isConflict(error) ? "TM_STAGE_SAVE_CONFLICT" : "TM_STAGE_SAVE_FAILED";
}

function workspaceFailureGuidance(reason: Parameters<typeof describeStageFailure>[0], error: unknown): string {
	return error instanceof Error && error.message === workspaceCapacityMessage
		? `${reason}: ${error.message}`
		: describeStageFailure(reason);
}

function isConflict(error: unknown): boolean {
	return (
		error instanceof Error &&
		["Workspace changed since it was loaded.", "Workspace store is locked."].includes(error.message)
	);
}

function showError(ctx: ExtensionContext, error: unknown): void {
	if (error instanceof GenerationCancelled) {
		ctx.ui.notify(describeStageFailure("TM_STAGE_CANCELLED"), "info");
		return;
	}
	const message = error instanceof Error ? error.message : "";
	const safe =
		error instanceof StageGenerationError ||
		isConflict(error) ||
		[
			workspaceCapacityMessage,
			"Threat-model storage must remain outside the surveyed project.",
			"Threat-model storage must be a private Pi directory outside the surveyed project.",
		].includes(message);
	ctx.ui.notify(
		`Threat model: ${safe ? message : "operation failed; saved checkpoints, if any, were retained."}`,
		"error",
	);
}
