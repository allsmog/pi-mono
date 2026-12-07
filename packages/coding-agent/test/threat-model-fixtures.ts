// Shared workspaces and harness setup for the threat-model interactive tests.
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { vi } from "vitest";
import type { ExtensionBindings } from "../src/core/agent-session.ts";
import type { ExtensionUIContext } from "../src/core/extensions/types.ts";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import { inspectThreatModel } from "../src/extensions/threat-model/tui.ts";
import { WorkspaceStore } from "../src/threat-model/workspace/store.ts";
import type { ThreatModelWorkspace } from "../src/threat-model/workspace.ts";
import { createHarness, type HarnessOptions } from "./suite/harness.ts";

/** Teardown steps a test file runs in reverse after each test. */
export type Cleanups = Array<() => void | Promise<void>>;

/** A notebook workspace with a Notes root scope, an Archive child scope and one local trust zone. */
export function notesWorkspace(root: string): ThreatModelWorkspace {
	return {
		version: 1,
		flowGraph: {
			version: 1,
			project: {
				name: "Notes",
				root,
				scannedAt: "2026-01-02T00:00:00.000Z",
				gitBranch: "main",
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
		rootScopeId: "notes",
		focus: { scopeId: "notes", stage: "S1", record: { kind: "scope", id: "notes" } },
		records: {
			scopes: [
				{
					id: "notes",
					title: "Notes",
					description: "Notebook",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
				{
					id: "archive",
					parentId: "notes",
					title: "Archive",
					description: "Archived notes",
					objectiveIds: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
			],
			trustZones: [
				{
					id: "local",
					scopeId: "notes",
					title: "Local notebook",
					trustAssumptions: [],
					flowNodeIds: [],
					evidenceIds: [],
				},
			],
			objectives: [],
			dataFlows: [],
			scenarios: [],
			controlObservations: [],
			impactAssessments: [],
			mitigationPriorities: [],
			evidence: [],
			contests: [],
			decisions: [],
		},
		completions: [],
	};
}

/** The notes workspace with no selected record, plus an archive zone, flow, scenario and mitigation. */
export function archiveWorkspace(root: string): ThreatModelWorkspace {
	const workspace = notesWorkspace(root);
	workspace.focus = { scopeId: "notes", stage: "S1" };
	workspace.records.trustZones.push({
		...workspace.records.trustZones[0],
		id: "archive-tray",
		scopeId: "archive",
		title: "Archive tray",
	});
	for (const [id, scopeId, zoneId] of [
		["draft-local", "notes", "local"],
		["draft-archive", "archive", "archive-tray"],
	]) {
		workspace.records.dataFlows.push({
			id,
			scopeId,
			title: "Draft copy",
			sourceZoneId: zoneId,
			targetZoneId: zoneId,
			dataCategories: ["Notes"],
			flowEdgeIds: [],
			evidenceIds: [],
		});
	}
	workspace.records.scenarios.push({
		id: "archive-retention",
		scopeId: "archive",
		title: "Review retention",
		concern: "Archived notes have no stated retention period.",
		architecturalAssumptions: [],
		objectiveIds: [],
		trustZoneIds: ["archive-tray"],
		dataFlowIds: ["draft-archive"],
		evidenceIds: [],
	});
	workspace.records.mitigationPriorities.push({
		id: "document-retention",
		scenarioId: "archive-retention",
		recommendation: "Document retention",
		priority: "unranked",
		rationale: "Confirm the desired retention period first.",
		controlObservationIds: [],
		impactAssessmentIds: [],
		evidenceIds: [],
	});
	return workspace;
}

/** Save a workspace for the harness project and bind the threat-model extension with `ui`; call `cleanup` after. */
export async function openWorkbench(ui: ExtensionUIContext, createWorkspace = notesWorkspace) {
	const base = await realpath(await mkdtemp(path.join(tmpdir(), "pi-host-test-")));
	const directory = path.join(base, "threat-model");
	vi.stubEnv("PI_CODING_AGENT_DIR", base);
	const harness = await createHarness({
		extensionFactories: [threatModelExtension],
		settings: { compaction: { enabled: false, keepRecentTokens: 1 } },
	});
	const cleanup = async () => {
		harness.cleanup();
		await rm(base, { recursive: true, force: true });
	};
	try {
		const root = await realpath(harness.tempDir);
		await mkdir(directory, { mode: 0o700 });
		const store = new WorkspaceStore(directory, createHash("sha256").update(root).digest("hex"));
		const saved = await store.save(createWorkspace(root), null);
		const errors: string[] = [];
		await harness.session.bindExtensions({ mode: "tui", uiContext: ui, onError: ({ error }) => errors.push(error) });
		return { harness, store, saved, errors, cleanup };
	} catch (error) {
		await cleanup();
		throw error;
	}
}

/** Open the inspector on an unsaved workspace through a harness bound to `ui`, and return its result. */
export async function inspectWorkspace(ui: ExtensionUIContext, workspace: ThreatModelWorkspace) {
	const harness = await createHarness({ withConfiguredAuth: false });
	try {
		await harness.session.bindExtensions({ mode: "tui", uiContext: ui });
		return await inspectThreatModel(harness.session.extensionRunner.createContext(), workspace, {});
	} finally {
		harness.cleanup();
	}
}

/** Paths for a project checkout `name` under a fresh temp base, with the agent dir stubbed and the project's workspace store. */
export async function threatModelProject(name: string, cleanups: Cleanups) {
	const base = await realpath(await mkdtemp(path.join(tmpdir(), "pi-threat-model-")));
	cleanups.push(() => rm(base, { recursive: true, force: true }));
	const project = path.join(base, name);
	const config = path.join(base, "agent");
	vi.stubEnv("PI_CODING_AGENT_DIR", config);
	const storeDir = path.join(config, "threat-model");
	const store = new WorkspaceStore(storeDir, createHash("sha256").update(project).digest("hex"));
	return { base, project, storeDir, store };
}

/** Options for {@link bindProjectHarness}: extra extensions after the threat-model one, and harness and binding settings. */
export interface ProjectHarnessOptions
	extends Pick<HarnessOptions, "extensionFactories" | "settings" | "sessionManager"> {
	onError?: ExtensionBindings["onError"];
}

/** A harness running the threat-model extension in `project` with only `read` active, bound in TUI mode to `uiContext`. */
export async function bindProjectHarness(
	project: string,
	uiContext: ExtensionUIContext,
	cleanups: Cleanups,
	options: ProjectHarnessOptions = {},
) {
	const harness = await createHarness({
		sessionManager: options.sessionManager,
		extensionFactories: [threatModelExtension, ...(options.extensionFactories ?? [])],
		initialActiveToolNames: ["read"],
		settings: options.settings,
	});
	cleanups.push(harness.cleanup);
	// The harness allocates a new cwd for each session. Point it at the project so every session, and a resume, share it.
	await rm(harness.tempDir, { recursive: true });
	await symlink(project, harness.tempDir, "junction");
	await harness.session.bindExtensions({ mode: "tui", uiContext, onError: options.onError });
	return harness;
}
