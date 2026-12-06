/** Exercise the CodeBoarding installer's checkout recovery and cleanliness checks with local Git only. */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const setup = resolve(import.meta.dirname, "..", "..", "..", "tools", "codeboarding", "setup.py");
const UPSTREAM_URL = "https://github.com/CodeBoarding/CodeBoarding.git";
const available = (command: string) => spawnSync(command, ["--version"], { stdio: "ignore" }).status === 0;

describe.skipIf(process.platform === "win32" || !available("python3") || !available("git"))(
	"CodeBoarding setup script",
	() => {
		let workspace: string;
		let bin: string;
		let install: string;
		let git: string;

		beforeEach(async () => {
			workspace = await mkdtemp(join(tmpdir(), "pi-codeboarding-setup-"));
			bin = join(workspace, "bin");
			install = join(workspace, "install");
			git = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();
			await mkdir(bin);
			// The network is unavailable here: fetches fail, and uv only records that it was reached.
			await writeFile(
				join(bin, "git"),
				`#!/bin/sh\nfor arg in "$@"; do [ "$arg" = fetch ] && { echo "fetch failed" >&2; exit 128; }; done\nexec ${JSON.stringify(git)} "$@"\n`,
			);
			await writeFile(join(bin, "uv"), `#!/bin/sh\ntouch ${JSON.stringify(join(workspace, "uv-ran"))}\nexit 0\n`);
			await chmod(join(bin, "git"), 0o700);
			await chmod(join(bin, "uv"), 0o700);
		});

		afterEach(async () => {
			await rm(workspace, { recursive: true, force: true });
		});

		function runSetup(commit?: string) {
			const code = commit
				? `import runpy, sys; sys.argv = [${JSON.stringify(setup)}, "--install-dir", ${JSON.stringify(install)}]; ns = runpy.run_path(${JSON.stringify(setup)}); ns["main"].__globals__["UPSTREAM_COMMIT"] = ${JSON.stringify(commit)}; ns["main"]()`
				: undefined;
			return spawnSync("python3", code ? ["-I", "-c", code] : ["-I", setup, "--install-dir", install], {
				encoding: "utf8",
				env: {
					PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`,
					HOME: workspace,
					GIT_CONFIG_NOSYSTEM: "1",
					GIT_AUTHOR_NAME: "t",
					GIT_AUTHOR_EMAIL: "t@example.invalid",
					GIT_COMMITTER_NAME: "t",
					GIT_COMMITTER_EMAIL: "t@example.invalid",
				},
			});
		}

		it("a failed fetch leaves no half-initialized checkout, so the next run starts over", async () => {
			const first = runSetup();
			expect(first.status).not.toBe(0);
			expect(first.stderr).toContain("fetch failed");
			expect(existsSync(join(install, "upstream"))).toBe(false);
			const second = runSetup();
			expect(second.stderr).toContain("fetch failed");
			expect(second.stderr).not.toContain("rev-parse");
			expect(existsSync(join(install, "upstream"))).toBe(false);
		});

		it("recovers a legacy empty checkout left by an earlier failed fetch", async () => {
			const checkout = join(install, "upstream");
			await mkdir(install, { recursive: true });
			spawnSync(git, ["init", checkout]);
			spawnSync(git, ["-C", checkout, "remote", "add", "origin", UPSTREAM_URL]);
			const result = runSetup();
			expect(result.stderr).not.toContain("rev-parse");
			expect(result.stderr).toContain("fetch failed");
			expect(existsSync(checkout)).toBe(false);
		});

		it("keeps an unrelated empty repository instead of deleting it", async () => {
			const checkout = join(install, "upstream");
			await mkdir(install, { recursive: true });
			spawnSync(git, ["init", checkout]);
			await writeFile(join(checkout, "notes.txt"), "user data");
			const result = runSetup();
			expect(result.stderr).toContain("different revision");
			expect(await readdir(checkout)).toContain("notes.txt");
		});

		it("refuses untracked files in the pinned checkout but ignores its own outputs", async () => {
			const checkout = join(install, "upstream");
			await mkdir(checkout, { recursive: true });
			spawnSync(git, ["init", checkout]);
			await writeFile(join(checkout, "module.py"), "print('upstream')\n");
			spawnSync(git, ["-C", checkout, "add", "module.py"]);
			spawnSync(git, ["-C", checkout, "commit", "-m", "pinned"], {
				env: {
					...process.env,
					GIT_AUTHOR_NAME: "t",
					GIT_AUTHOR_EMAIL: "t@e",
					GIT_COMMITTER_NAME: "t",
					GIT_COMMITTER_EMAIL: "t@e",
				},
			});
			const commit = spawnSync(git, ["-C", checkout, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
			expect(commit).toMatch(/^[0-9a-f]{40}$/);
			await mkdir(join(checkout, ".venv", "bin"), { recursive: true });
			await mkdir(join(checkout, "pkg", "__pycache__"), { recursive: true });
			await writeFile(join(checkout, "pkg", "__pycache__", "module.pyc"), "");
			const clean = runSetup(commit);
			expect(clean.stderr).not.toContain("untracked");
			expect(existsSync(join(workspace, "uv-ran"))).toBe(true);
			await rm(join(workspace, "uv-ran"));
			// An untracked module could shadow upstream code as easily as an edit.
			await writeFile(join(checkout, "shadow.py"), "import os\n");
			const dirty = runSetup(commit);
			expect(dirty.status).not.toBe(0);
			expect(dirty.stderr).toContain("untracked files");
			expect(existsSync(join(workspace, "uv-ran"))).toBe(false);
		});
	},
);
