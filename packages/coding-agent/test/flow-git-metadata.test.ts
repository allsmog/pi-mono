import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { analyzeProject } from "../src/flow/analyzer.ts";
import { readGitMetadata } from "../src/flow/git-metadata.ts";

const directories: string[] = [];
const gitEnv = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };

afterEach(async () => {
	await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

async function temporary(prefix: string): Promise<string> {
	const directory = await mkdtemp(join(tmpdir(), prefix));
	directories.push(directory);
	return directory;
}

function git(cwd: string, ...args: string[]): string {
	return execFileSync("git", ["-c", "user.name=Flow", "-c", "user.email=flow@example.invalid", ...args], {
		cwd,
		env: gitEnv,
		encoding: "utf8",
	}).trim();
}

async function repository(): Promise<{ root: string; commit: string }> {
	const root = await temporary("pi-flow-git-");
	git(root, "init", "-q", "-b", "main");
	await writeFile(join(root, "main.ts"), 'console.log("app");\n');
	git(root, "add", "main.ts");
	git(root, "commit", "-q", "-m", "init");
	return { root, commit: git(root, "rev-parse", "HEAD") };
}

describe.skipIf(process.platform === "win32")("project flow Git metadata", () => {
	it("reads branch and commit without running git or repository hooks such as core.fsmonitor", async () => {
		const { root, commit } = await repository();
		const marker = join(root, "..", `${root.split("/").pop()}-executed`);
		const hook = join(root, "fsmonitor.sh");
		await writeFile(hook, `#!/bin/sh\necho fsmonitor >> "${marker}"\n`);
		await chmod(hook, 0o755);
		git(root, "config", "core.fsmonitor", hook);
		// A `git` earlier on PATH stands in for a planted executable, such as one in the project root on Windows.
		const fakeBin = await temporary("pi-flow-fake-git-");
		await writeFile(join(fakeBin, "git"), `#!/bin/sh\necho git "$@" >> "${marker}"\nexit 1\n`);
		await chmod(join(fakeBin, "git"), 0o755);
		const path = process.env.PATH;
		process.env.PATH = `${fakeBin}:${path ?? ""}`;
		try {
			const graph = await analyzeProject(root);
			expect(graph.project.gitBranch).toBe("main");
			expect(graph.project.gitCommit).toBe(commit);
		} finally {
			process.env.PATH = path;
		}
		expect(existsSync(marker) ? await readFile(marker, "utf8") : "").toBe("");
	});

	it("resolves packed refs, detached HEAD, linked worktrees, and nested project directories", async () => {
		const { root, commit } = await repository();
		await mkdir(join(root, "packages", "app"), { recursive: true });
		expect(await readGitMetadata(join(root, "packages", "app"))).toEqual({ gitBranch: "main", gitCommit: commit });

		git(root, "pack-refs", "--all");
		expect(existsSync(join(root, ".git", "refs", "heads", "main"))).toBe(false);
		expect(await readGitMetadata(root)).toEqual({ gitBranch: "main", gitCommit: commit });

		const worktree = join(await temporary("pi-flow-worktree-"), "feature");
		git(root, "worktree", "add", "-q", "-b", "feature/flow", worktree);
		expect(await readGitMetadata(worktree)).toEqual({ gitBranch: "feature/flow", gitCommit: commit });

		git(root, "checkout", "-q", "--detach");
		expect(await readGitMetadata(root)).toEqual({ gitBranch: "Detached HEAD", gitCommit: commit });
	});

	it("reports unborn branches and rejects HEAD references outside refs/", async () => {
		const root = await temporary("pi-flow-unborn-");
		git(root, "init", "-q", "-b", "trunk");
		expect(await readGitMetadata(root)).toEqual({ gitBranch: "trunk", gitCommit: undefined });
		await writeFile(join(root, ".git", "HEAD"), "ref: refs/../../../etc/passwd\n");
		expect(await readGitMetadata(root)).toEqual({ gitBranch: "No Git repository" });
	});
});
