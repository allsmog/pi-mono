import { createHash } from "node:crypto";
import { access, chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fauxAssistantMessage } from "@earendil-works/pi-ai";
import { WorkspaceStore } from "@earendil-works/pi-threat-model";
import { afterEach, describe, expect, it, vi } from "vitest";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import { createHarness, createTestUiContext } from "./suite/harness.ts";

const commit = "0123456789abcdef0123456789abcdef01234567";
const cleanups: Array<() => void | Promise<void>> = [];

afterEach(async () => {
	for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
	vi.unstubAllEnvs();
});

/** Git config that runs a hook whenever Git refreshes the index, e.g. during `git status`. */
async function hostileConfig(gitDir: string, marker: string): Promise<void> {
	const hook = join(gitDir, "..", "fsmonitor-hook.sh");
	await writeFile(hook, `#!/bin/sh\ntouch "${marker}"\n`);
	await chmod(hook, 0o755);
	await writeFile(
		join(gitDir, "config"),
		`[core]\n\trepositoryformatversion = 0\n\tfsmonitor = "${hook}"\n[filter "notes"]\n\tclean = "${hook}"\n\tsmudge = "${hook}"\n`,
	);
}

async function setup(layout: (base: string, project: string, marker: string) => Promise<void>) {
	const base = await realpath(await mkdtemp(join(tmpdir(), "pi-threat-model-git-probe-")));
	cleanups.push(() => rm(base, { recursive: true, force: true }));
	const project = join(base, "notes");
	const marker = join(base, "fsmonitor-ran");
	await mkdir(project);
	await writeFile(join(project, "package.json"), JSON.stringify({ name: "notes", private: true }));
	await writeFile(join(project, "index.js"), 'export const title = "Notes";\n');
	await writeFile(join(project, ".gitattributes"), "* filter=notes\n");
	await layout(base, project, marker);
	const config = join(base, "agent");
	vi.stubEnv("PI_CODING_AGENT_DIR", config);
	const store = new WorkspaceStore(join(config, "threat-model"), createHash("sha256").update(project).digest("hex"));
	const harness = await createHarness({
		extensionFactories: [threatModelExtension],
		initialActiveToolNames: ["read"],
	});
	cleanups.push(harness.cleanup);
	await rm(harness.tempDir, { recursive: true });
	await symlink(project, harness.tempDir, "junction");
	const statuses: string[] = [];
	await harness.session.bindExtensions({
		mode: "tui",
		uiContext: createTestUiContext({
			setStatus: (_key, text) => {
				if (text !== undefined) statuses.push(text);
			},
		}),
	});
	const markerExists = () =>
		access(marker).then(
			() => true,
			() => false,
		);
	return { harness, store, statuses, markerExists };
}

async function openTwice({ harness, store, statuses }: Awaited<ReturnType<typeof setup>>) {
	// Survey and seed the workspace, then fail S1 without a provider response.
	harness.setResponses([fauxAssistantMessage([], { stopReason: "error", errorMessage: "offline" })]);
	await harness.session.prompt("/threat-model");
	expect(harness.getPendingResponseCount()).toBe(0);
	const seeded = await store.load();
	if (!seeded) throw new Error("Expected the surveyed workspace to be saved");
	// Reopen through the inspect probe. The default selector declines resuming the unfinished draft.
	const beforeReopen = statuses.length;
	await harness.session.prompt("/threat-model");
	return { workspace: seeded.workspace, reopenStatuses: statuses.slice(beforeReopen) };
}

describe("threat-model repository probe", () => {
	it("reads HEAD without running Git, so repository config cannot execute commands", async () => {
		const context = await setup(async (_base, project, marker) => {
			const gitDir = join(project, ".git");
			await mkdir(join(gitDir, "refs", "heads"), { recursive: true });
			await mkdir(join(gitDir, "objects"));
			await writeFile(join(gitDir, "HEAD"), "ref: refs/heads/main\n");
			await writeFile(join(gitDir, "refs", "heads", "main"), `${commit}\n`);
			await hostileConfig(gitDir, marker);
		});
		const { workspace, reopenStatuses } = await openTwice(context);
		expect(workspace.flowGraph.project.gitBranch).toBe("main");
		// Without running Git the tree cannot be certified clean, so no commit is stamped.
		expect(workspace.flowGraph.project.gitCommit).toBeUndefined();
		expect(reopenStatuses).not.toContain("Threat model: surveying static architecture");
		expect(await context.markerExists()).toBe(false);
	});

	it("follows a linked worktree's gitdir file, commondir, and packed refs", async () => {
		const context = await setup(async (base, project, marker) => {
			const common = join(base, "main.git");
			const worktree = join(common, "worktrees", "notes");
			await mkdir(worktree, { recursive: true });
			await mkdir(join(common, "refs", "heads"), { recursive: true });
			await mkdir(join(common, "objects"));
			await writeFile(join(common, "HEAD"), "ref: refs/heads/main\n");
			await writeFile(
				join(common, "packed-refs"),
				`# pack-refs with: peeled fully-peeled sorted\n${commit} refs/heads/review\n`,
			);
			await writeFile(join(worktree, "HEAD"), "ref: refs/heads/review\n");
			await writeFile(join(worktree, "commondir"), "../..\n");
			await writeFile(join(worktree, "gitdir"), `${join(project, ".git")}\n`);
			await writeFile(join(project, ".git"), "gitdir: ../main.git/worktrees/notes\n");
			await hostileConfig(common, marker);
		});
		const { workspace } = await openTwice(context);
		expect(workspace.flowGraph.project.gitBranch).toBe("review");
		expect(await context.markerExists()).toBe(false);
	});

	it("labels a detached HEAD", async () => {
		const context = await setup(async (_base, project, marker) => {
			const gitDir = join(project, ".git");
			await mkdir(join(gitDir, "refs"), { recursive: true });
			await mkdir(join(gitDir, "objects"));
			await writeFile(join(gitDir, "HEAD"), `${commit}\n`);
			await hostileConfig(gitDir, marker);
		});
		const { workspace } = await openTwice(context);
		expect(workspace.flowGraph.project.gitBranch).toBe("Detached HEAD");
		expect(await context.markerExists()).toBe(false);
	});
});
