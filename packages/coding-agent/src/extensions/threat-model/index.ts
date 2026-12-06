import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { lstat, mkdir, readdir, realpath, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual, promisify } from "node:util";
import {
	adaptFlowGraph,
	applyWorkspaceEdit,
	captureWorkspaceSnapshot,
	checkWorkspaceFreshness,
	completedStagesForScope,
	type EvidenceFreshness,
	exportThreatModelHtml,
	exportThreatModelMarkdown,
	type FlowGraph,
	getScopeContext,
	legacyWorkspaceLockMessage,
	listRecordedWorkspaceOverrides,
	reconcileWorkspaceSurvey,
	type StageId,
	type StoredWorkspace,
	sanitizeToolResult,
	scanWorkspaceManifests,
	summarizeContestReview,
	type ThreatModelWorkspace,
	type WorkspaceEditProposal,
	type WorkspaceFreshnessOptions,
	type WorkspaceFreshnessReport,
	type WorkspaceQueryContext,
	WorkspaceStore,
	withoutGraphExcerpts,
	workspaceCapacityMessage,
} from "@earendil-works/pi-threat-model";
import { getKeybindings } from "@earendil-works/pi-tui";
import { getAgentDir } from "../../config.ts";
import type { ExtensionAPI, ExtensionContext } from "../../core/extensions/types.ts";
import { isDisplayOnlySessionMessage } from "../../core/session-manager.ts";
import { analyzeProjectFlow } from "../../flow/project-analysis.ts";
import {
	type ChatToolAction,
	type ChatToolStatus,
	prepareThreatModelChat,
	registerThreatModelChatTools,
	THREAT_MODEL_CHAT_TOOL_NAMES,
} from "./chat-tools.ts";
import {
	createThreatModelFocusPointer,
	renderFocusGrounding,
	resolveThreatModelFocus,
	THREAT_MODEL_FOCUS_ENTRY,
} from "./compaction.ts";
import { type DraftPass, type GeneratedStage, pairedStages } from "./prompts.ts";
import {
	draftThreatModelPass,
	draftThreatModelStage,
	StageFailure,
	type StageFailureCode,
	type StageProgressEvent,
	supportsPairedDrafts,
} from "./stage-tools.ts";
import {
	buildStageCardMessage,
	createThreatModelStageDisplay,
	describeStageFailure,
	registerThreatModelStageRenderer,
	type StageReceipt,
} from "./stream-ui.ts";
import { type InspectorResumeState, inspectThreatModel } from "./tui.ts";

const stages: readonly GeneratedStage[] = ["S1", "S2", "S3", "S4", "S5", "S6"];
const feature = "threat-model";
const chatAnchor = "threat-model-chat-anchor";
const chatToolNames = new Set<string>(THREAT_MODEL_CHAT_TOOL_NAMES);
const executeFile = promisify(execFile);
const probeExcludedDirs = new Set([".git", "node_modules", "dist", "target", "build", "vendor", "venv", "__pycache__"]);

class GenerationCancelled extends Error {}
class StageGenerationError extends Error {}

type RepoProbe =
	| {
			kind: "git";
			commit?: string;
			branch: string;
			clean: boolean;
			statusDigest: string;
			dirtyStamp?: string;
	  }
	| {
			kind: "fs";
			digest: string;
	  };

interface SurveyContext {
	token: string;
	graph: FlowGraph;
	manifests: Awaited<ReturnType<typeof scanWorkspaceManifests>>;
	fingerprints: NonNullable<WorkspaceFreshnessOptions["surveyFingerprints"]>;
	report: WorkspaceFreshnessReport;
	probe?: RepoProbe;
}

interface SessionWorkspace {
	root: string;
	directory: string;
	key: string;
	store: WorkspaceStore;
	sessionId: string;
	handoff?: { state: InspectorResumeState; draft: string; token: string; groundingSkipped?: boolean };
	repoProbe?: RepoProbe;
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

/** Pi owns the workbench controls and writes; repository data never authorizes either. */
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

			let probeBefore: RepoProbe | undefined;
			if (mode === "inspect" && loaded && loaded.workspace.surveyFingerprints !== undefined) {
				probeBefore = await probeRepo(owner.root, loaded.workspace, signal);
				signal.throwIfAborted();
				if (matchingFreshness(owner, loaded) && sameRepoProbe(owner.repoProbe, probeBefore)) {
					return loaded;
				}
				if (
					probeBefore?.kind === "git" &&
					probeBefore.clean &&
					probeBefore.commit !== undefined &&
					loaded.workspace.flowGraph.project.gitCommit === probeBefore.commit
				) {
					const report = await checkWorkspaceFreshness(loaded.workspace, {
						root: owner.root,
						graph: loaded.workspace.flowGraph,
						signal,
					});
					signal.throwIfAborted();
					owner.freshness = checkedFreshness(loaded, undefined, report);
					owner.repoProbe = probeBefore;
					return loaded;
				}
			}

			let currentGraph: FlowGraph;
			let manifests: Awaited<ReturnType<typeof scanWorkspaceManifests>>;
			let fingerprints: NonNullable<WorkspaceFreshnessOptions["surveyFingerprints"]>;
			let report: WorkspaceFreshnessReport;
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
				probeBefore = sharedSurvey.survey.probe;
			} else {
				setStatus("Threat model: surveying static architecture");
				const [graph, scannedManifests, gitProbe] = await Promise.all([
					analyzeProjectFlow(owner.root, { mode: "predigest", signal }),
					scanWorkspaceManifests(owner.root, signal),
					probeBefore === undefined ? probeGitIfPresent(owner.root, signal) : Promise.resolve(probeBefore),
				]);
				signal.throwIfAborted();
				manifests = scannedManifests;
				probeBefore = gitProbe;
				const surveyed = loaded?.workspace ?? seedWorkspace(graph, manifests);
				const update = await reconcileWorkspaceSurvey(surveyed, graph, manifests, signal);
				signal.throwIfAborted();
				currentGraph = update.survey;
				fingerprints = update.fingerprints;
				const withLedger =
					update.workspace.surveyFingerprints !== undefined
						? update.workspace
						: {
								...update.workspace,
								// Persist an empty ledger on changed legacy surveys before showing the inspector.
								// Otherwise a later unchanged reopen would misclassify pending work as completed.
								surveyFingerprints:
									loaded && update.unchangedInventory
										? [...fingerprints].flatMap(([id, values]) =>
												(["S1", "S2"] as const).flatMap((stage) =>
													completedStagesForScope(surveyed, id).has(stage)
														? [{ scopeId: id, stage, fingerprint: values[stage] }]
														: [],
												),
											)
										: [],
							};
				const workspace = applyGitSurveyStamp(withLedger, probeBefore, fingerprints);
				if (loaded) {
					stored = workspace === loaded.workspace ? loaded : await saveCheckedWorkspace(owner, loaded, workspace);
				} else {
					signal.throwIfAborted();
					stored = await owner.store.save(
						captureWorkspaceSnapshot(workspace, workspace.rootScopeId, "S1", undefined, "seed"),
						null,
					);
				}
				signal.throwIfAborted();
				const freshnessGraph =
					probeBefore?.kind === "git" && probeBefore.commit !== undefined
						? { ...currentGraph, project: { ...currentGraph.project, gitCommit: probeBefore.commit } }
						: currentGraph;
				report = await checkWorkspaceFreshness(stored.workspace, {
					root: owner.root,
					graph: freshnessGraph,
					surveyFingerprints: fingerprints,
					signal,
				});
				signal.throwIfAborted();
				owner.freshness = checkedFreshness(stored, fingerprints, report);
				owner.repoProbe =
					probeBefore?.kind === "git" ? probeBefore : await probeFilesystem(owner.root, stored.workspace, signal);
				if (commandSurvey) {
					commandSurvey.current = {
						token: stored.token,
						graph: currentGraph,
						manifests,
						fingerprints,
						report,
						probe: owner.repoProbe,
					};
				}
			}

			const selected = scopeId ?? resolveLiveScopeId(stored.workspace);
			getScopeContext(stored.workspace, selected);
			if (mode === "inspect") return stored;
			const currentFingerprints = fingerprints.get(selected)!;
			const initial = nextStages(stored.workspace, selected);
			let planned = initial;
			const freshnessGraph =
				probeBefore?.kind === "git" && probeBefore.commit !== undefined
					? { ...currentGraph, project: { ...currentGraph.project, gitCommit: probeBefore.commit } }
					: currentGraph;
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
				const { surveyFingerprints } = stored.workspace;
				for (const stage of ["S1", "S2"] as const) {
					if (
						surveyFingerprints?.find((receipt) => receipt.scopeId === selected && receipt.stage === stage)
							?.fingerprint !== currentFingerprints[stage]
					) {
						changedSurveyStages.add(stage);
					}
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
				// While chat is settling, Pi queues this as a transcript append, not a continuation.
				pi.sendMessage(buildStageCardMessage(event), { triggerTurn: false });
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
								first: await draftThreatModelStage(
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
								),
								second: undefined,
							};
					saving = true;
					const capture = (workspace: ThreatModelWorkspace, completed: GeneratedStage) => {
						const checkpoint = captureWorkspaceSnapshot(workspace, selected, completed);
						if (completed === "S1" || completed === "S2") {
							checkpoint.surveyFingerprints = [
								...(checkpoint.surveyFingerprints ?? []).filter(
									({ scopeId: id, stage: recorded }) => id !== selected || recorded !== completed,
								),
								{ scopeId: selected, stage: completed, fingerprint: currentFingerprints[completed] },
							];
						}
						return checkpoint;
					};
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
						captureWorkspaceSnapshot(stored.workspace, selected, "S7"),
						probeBefore,
						fingerprints,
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
			if (owner.repoProbe?.kind !== "git") {
				owner.repoProbe = await probeFilesystem(owner.root, stored.workspace, signal);
			}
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
		options: { signal?: AbortSignal; isCurrent: () => boolean },
	): Promise<ChatToolStatus> => {
		const { signal, isCurrent } = options;
		let declined = false;
		let unshowable = false;
		try {
			const next = await applyWorkspaceEdit(stored.workspace, proposal, {
				actor: "Pi reviewer",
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
				return previewEdit(owner, stored, action.proposal, ctx, { signal, isCurrent: () => chatRun === run });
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
		const path = await writeModelExport(owner, stored.workspace, format);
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
			ctx.ui.notify("Usage: /threat-model [drill [scope-id] | regen | export [md|html]]", "warning");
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
				const focus = resolveThreatModelFocus(stored.workspace);
				if (focus.snapshotId === undefined) {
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
					owner.handoff = { state: resume, draft: chat.draft, token: stored.token };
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
				if (result.focus.snapshotId !== undefined && result.action.kind !== "drill") {
					notice = "Snapshots are read-only.";
					continue;
				}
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
							{ signal, isCurrent: () => commandRun === run },
						);
						if (!stillRunning(owner)) return;
						if (status === "conflict") throw new Error("Workspace changed since it was loaded.");
						if (status === "unavailable") ctx.ui.notify("Could not record the contest.", "warning");
						stored = (await owner.store.load()) ?? stored;
						if (!stillRunning(owner)) return;
						showFocus(ctx, owner, stored);
					}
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
	pi.registerCommand(feature, {
		description: "Inspect defensive architecture, drill into a scope, regenerate stale drafts, or export",
		handler: open,
	});
	registerThreatModelStageRenderer(pi);
	pi.on("context", (event) => {
		const messages = event.messages.filter((message) => !isDisplayOnlySessionMessage(message));
		if (messages.length !== event.messages.length) return { messages };
	});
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
			const stages = focus.snapshotId ? [] : focusedPendingStages(owner, saved, focus.scopeId);
			return { systemPrompt: `${event.systemPrompt}\n\n${renderFocusGrounding(saved.workspace, stages)}` };
		}
	});
	pi.on("session_compact", async (_event, ctx) => {
		if (!active || !isActive(ctx)) return;
		const owner = active;
		const saved = await owner.store.load().catch(() => undefined);
		if (saved && active === owner && isActive(ctx))
			pi.appendEntry(THREAT_MODEL_FOCUS_ENTRY, createThreatModelFocusPointer(saved.workspace));
	});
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

function seedWorkspace(
	graph: FlowGraph,
	manifests: Awaited<ReturnType<typeof scanWorkspaceManifests>>,
): ThreatModelWorkspace {
	const { rootScopeId, scopes, trustZones, dataFlows, evidence, warnings } = adaptFlowGraph(graph, manifests);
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
		snapshots: [],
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
	workspace: ThreatModelWorkspace,
	format: "md" | "html",
): Promise<string> {
	await assertPrivateDirectory(owner.root, owner.directory);
	const path = join(owner.directory, `${owner.key}-${randomUUID()}.${format}`);
	const { snapshotId } = resolveThreatModelFocus(workspace);
	const output =
		format === "html"
			? exportThreatModelHtml(workspace, { snapshotId })
			: exportThreatModelMarkdown(workspace, { snapshotId });
	await writeFile(path, output, { flag: "wx", mode: 0o600 });
	return terminalText(path);
}

function terminalText(value: string): string {
	return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
}

type EditPreviewField = readonly [label: string, value: readonly string[] | string];

function editPreviewFields(proposal: WorkspaceEditProposal): EditPreviewField[] {
	const fields: EditPreviewField[] = [
		["Change", proposal.kind],
		["Scope", proposal.scopeId],
	];
	if (proposal.kind === "contest" || proposal.kind === "decision") {
		fields.push(["Target", proposal.target.id], ["Target kind", proposal.target.kind]);
		if (proposal.kind === "decision") fields.push(["Contest ID", proposal.contestId], ["Outcome", proposal.outcome]);
		if (proposal.evidenceIds !== undefined) fields.push(["Evidence IDs", proposal.evidenceIds]);
		fields.push(["Reason", proposal.kind === "contest" ? proposal.concern : proposal.rationale]);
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
	const { text, nonce, truncated } = sanitizeToolResult(raw, { maxBytes });
	return !truncated && text === `[UNTRUSTED DATA ${nonce}]\n${raw}\n[END UNTRUSTED DATA ${nonce}]` ? text : undefined;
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

function hasSurveyFingerprintDrift(
	workspace: ThreatModelWorkspace,
	fingerprints: NonNullable<WorkspaceFreshnessOptions["surveyFingerprints"]>,
): boolean {
	const saved = new Map(
		workspace.surveyFingerprints?.map(({ scopeId, stage, fingerprint }) => [
			JSON.stringify([scopeId, stage]),
			fingerprint,
		]),
	);
	for (const { id: scopeId } of workspace.records.scopes) {
		const completed = completedStagesForScope(workspace, scopeId);
		const current = fingerprints.get(scopeId);
		if (!current) continue;
		for (const stage of ["S1", "S2"] as const) {
			if (completed.has(stage) && saved.get(JSON.stringify([scopeId, stage])) !== current[stage]) return true;
		}
	}
	return false;
}

function applyGitSurveyStamp(
	workspace: ThreatModelWorkspace,
	probe: RepoProbe | undefined,
	fingerprints: NonNullable<WorkspaceFreshnessOptions["surveyFingerprints"]>,
): ThreatModelWorkspace {
	if (probe?.kind !== "git") return workspace;
	const { project } = workspace.flowGraph;
	// Record gitCommit only when the tree is clean and no completed S1/S2 stage has pending survey drift.
	const nextCommit = probe.clean && !hasSurveyFingerprintDrift(workspace, fingerprints) ? probe.commit : undefined;
	const nextBranch = probe.clean ? probe.branch : project.gitBranch;
	if (project.gitCommit === nextCommit && project.gitBranch === nextBranch) return workspace;
	const nextProject = { ...project, gitBranch: nextBranch };
	if (nextCommit !== undefined) nextProject.gitCommit = nextCommit;
	else delete nextProject.gitCommit;
	return { ...workspace, flowGraph: { ...workspace.flowGraph, project: nextProject } };
}

function sameRepoProbe(a: RepoProbe | undefined, b: RepoProbe | undefined): boolean {
	if (!a || !b || a.kind !== b.kind) return false;
	if (a.kind === "fs" && b.kind === "fs") return a.digest === b.digest;
	if (a.kind === "git" && b.kind === "git") {
		if (a.commit !== b.commit || a.clean !== b.clean || a.statusDigest !== b.statusDigest) return false;
		if (a.clean) return true;
		return a.dirtyStamp !== undefined && a.dirtyStamp === b.dirtyStamp;
	}
	return false;
}

async function findGitRoot(root: string): Promise<{ inGit: boolean; isRepoRoot: boolean }> {
	let current = root;
	for (let depth = 0; depth < 64; depth++) {
		try {
			await lstat(join(current, ".git"));
			return { inGit: true, isRepoRoot: current === root };
		} catch {
			const parent = dirname(current);
			if (parent === current) return { inGit: false, isRepoRoot: false };
			current = parent;
		}
	}
	return { inGit: false, isRepoRoot: false };
}

async function probeGitIfPresent(root: string, signal?: AbortSignal): Promise<RepoProbe | undefined> {
	const git = await findGitRoot(root);
	if (!git.inGit) return undefined;
	return probeGitRepo(root, git.isRepoRoot, signal);
}

async function probeRepo(
	root: string,
	workspace: ThreatModelWorkspace,
	signal?: AbortSignal,
): Promise<RepoProbe | undefined> {
	const git = await findGitRoot(root);
	if (git.inGit) return probeGitRepo(root, git.isRepoRoot, signal);
	return probeFilesystem(root, workspace, signal);
}

function nthSpaceTail(line: string, count: number): string | undefined {
	let pos = -1;
	for (let i = 0; i < count; i++) {
		pos = line.indexOf(" ", pos + 1);
		if (pos === -1) return undefined;
	}
	return line.slice(pos + 1);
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

async function probeGitRepo(root: string, isRepoRoot: boolean, signal?: AbortSignal): Promise<RepoProbe | undefined> {
	try {
		const { stdout } = await executeFile(
			"git",
			[
				"--no-optional-locks",
				"-C",
				root,
				"status",
				"--porcelain=v2",
				"--branch",
				"--untracked-files=normal",
				"-z",
				"--",
				".",
			],
			{ timeout: 3000, maxBuffer: 4 * 1024 * 1024, signal },
		);
		let oid: string | undefined;
		let head: string | undefined;
		const statusEntries: string[] = [];
		const dirtyPaths: string[] = [];
		let hasUntrackedDir = false;
		const tokens = stdout.split("\0");
		for (let i = 0; i < tokens.length; i++) {
			const entry = tokens[i];
			if (!entry) continue;
			if (entry.startsWith("# ")) {
				if (entry.startsWith("# branch.oid ")) oid = entry.slice("# branch.oid ".length).trim();
				else if (entry.startsWith("# branch.head ")) head = entry.slice("# branch.head ".length).trim();
				continue;
			}
			if (entry.startsWith("2 ")) {
				const origPath = tokens[++i] ?? "";
				statusEntries.push(`${entry}\0${origPath}`);
				const path = nthSpaceTail(entry, 9);
				if (path) dirtyPaths.push(path);
				continue;
			}
			statusEntries.push(entry);
			if (entry.startsWith("? ")) {
				const path = entry.slice(2);
				if (path.endsWith("/")) hasUntrackedDir = true;
				else if (path) dirtyPaths.push(path);
			} else if (entry.startsWith("1 ")) {
				const path = nthSpaceTail(entry, 8);
				if (path) dirtyPaths.push(path);
			} else if (entry.startsWith("u ")) {
				const path = nthSpaceTail(entry, 10);
				if (path) dirtyPaths.push(path);
			}
		}
		const commit = oid && oid !== "(initial)" && /^[a-f0-9]{40,64}$/.test(oid) ? oid : undefined;
		const branch =
			head && head !== "(detached)" ? head.slice(0, 160) : commit ? "Detached HEAD" : "No Git repository";
		const clean = statusEntries.length === 0;
		const statusDigest = createHash("sha256").update(statusEntries.join("\0")).digest("hex");
		let dirtyStamp: string | undefined = clean ? "" : undefined;
		if (!clean && isRepoRoot && !hasUntrackedDir && dirtyPaths.length <= 256) {
			dirtyStamp = await statPathDigest(root, [...new Set(dirtyPaths)].sort(), "dirty", signal);
		}
		return { kind: "git", commit, branch, clean, statusDigest, dirtyStamp };
	} catch (error) {
		if (signal?.aborted) throw error;
		return undefined;
	}
}

async function probeFilesystem(
	root: string,
	workspace: ThreatModelWorkspace,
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
		return { kind: "fs", digest };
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
	const savedSurvey = new Map(
		workspace.surveyFingerprints?.map(({ scopeId, stage, fingerprint }) => [
			JSON.stringify([scopeId, stage]),
			fingerprint,
		]),
	);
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
					((stage === "S1" || stage === "S2") &&
						survey &&
						survey[stage] !== savedSurvey.get(JSON.stringify([scopeId, stage]))),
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
	const { scopeId, stage, record, snapshotId } = resolveThreatModelFocus(stored.workspace);
	const { text, nonce, truncated } = sanitizeToolResult(record?.id ?? scopeId, { maxBytes: 24 });
	const display = terminalText(
		text.slice(`[UNTRUSTED DATA ${nonce}]\n`.length, -`\n[END UNTRUSTED DATA ${nonce}]`.length),
	);
	const target = (display.trim() || "[hidden]") + (truncated ? "…" : "");
	const label = `TM · ${focusViews[stage]} · ${target}`;
	if (snapshotId) return `${label} · snapshot`;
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
		before.workspace.snapshots === workspace.snapshots &&
		before.workspace.surveyFingerprints === workspace.surveyFingerprints &&
		before.workspace.completedStages === workspace.completedStages;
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
		saved.workspace.snapshots
			.slice(before.workspace.snapshots.length)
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
	return error instanceof Error && [legacyWorkspaceLockMessage, workspaceCapacityMessage].includes(error.message)
		? `${reason}: ${error.message}`
		: describeStageFailure(reason);
}

function isConflict(error: unknown): boolean {
	return (
		error instanceof Error &&
		["Workspace changed since it was loaded.", "Workspace store is locked.", legacyWorkspaceLockMessage].includes(
			error.message,
		)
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
