import { createHash } from "node:crypto";
import { link, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createGitIgnoreMatcher, scanWorkspaceManifests } from "../src/scope/manifest-scanner.ts";

const temporary: string[] = [];

afterEach(async () => {
	await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

async function fixture(files: Record<string, string> = {}): Promise<string> {
	const directory = await mkdtemp(join(tmpdir(), "threat-model-manifests-"));
	temporary.push(directory);
	for (const [path, text] of Object.entries(files)) {
		const destination = join(directory, path);
		await mkdir(dirname(destination), { recursive: true });
		await writeFile(destination, text);
	}
	return directory;
}

describe("scanWorkspaceManifests", () => {
	it("maps independently evidenced nested modules deterministically and groups manifests by directory", async () => {
		const files = {
			"services/web/package.json": '{"name":"@demo/web","scripts":{"build":"never invoke this script"}}',
			"package.json": '{"name":"demo","workspaces":["services/*","unverified"]}',
			"services/engine/Cargo.toml": '[package]\nname = "engine" # comment\nversion = "0.1.0"\n',
			"services/engine/build.rs": 'fn main() { println!("not read"); }',
			"python/pyproject.toml": "[build-system]\nrequires = [\"setuptools\"]\n[project]\nname = 'workers'\n",
			"python/requirements.txt": "requests>=2\n",
			"python/legacy/setup.cfg": "[metadata]\nname = legacy\n",
			"go/go.work": "go 1.23\nuse ./worker\n",
			"go/worker/go.mod": "// Go worker\nmodule example.test/acme/worker\n",
			"go/worker/package.json": '{"private":true}',
			"unverified/README.md": "not independently evidenced",
		};
		const scan = await scanWorkspaceManifests(await fixture(files));
		const reversed = await fixture(Object.fromEntries(Object.entries(files).reverse()));
		expect(await scanWorkspaceManifests(reversed)).toEqual(scan);
		expect(scan.warnings).toEqual([]);
		expect(scan.modules.map(({ directory, title }) => [directory, title])).toEqual([
			[".", "demo"],
			["go", "go"],
			["python", "workers"],
			["go/worker", "worker"],
			["python/legacy", "legacy"],
			["services/engine", "engine"],
			["services/web", "@demo/web"],
		]);
		expect(scan.modules.find(({ directory }) => directory === "go/worker")?.evidenceIds).toHaveLength(2);
		const project = scan.evidence.find(({ summary }) => summary === "Python project manifest");
		expect(project?.provenance).toMatchObject({ kind: "source", file: "python/pyproject.toml", line: 4 });
		expect(JSON.stringify(scan)).not.toContain("never invoke this script");
	});

	it("records only categories and locations for deployment evidence, without inferring deployed modules", async () => {
		const marker = "fixture-value-never-emitted";
		const files = {
			"package.json": JSON.stringify({ name: "app", token: marker }),
			Dockerfile: `FROM scratch\nENV SAMPLE=${marker}\n`,
			"compose.yaml": `services:\n  web:\n    environment:\n      SAMPLE: ${marker}\n`,
			"infra/main.tf": `variable "sample" { default = "${marker}" }\n`,
			"infra/k8s/app.yaml": `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ${marker}\n`,
			"infra/k8s/readme.yml": "spec: |\n  apiVersion: apps/v1\n  kind: Deployment\n",
			"infra/k8s/combined.yml": "note: first document\n---\napiVersion: apps/v1\nkind: Deployment\n",
			"infra/chart/Chart.yaml": `apiVersion: v2\nname: ${marker}\n`,
		};
		const sha = (file: keyof typeof files) => createHash("sha256").update(files[file]).digest("hex");
		const directory = await fixture(files);
		const scan = await scanWorkspaceManifests(directory);
		expect(scan.modules.map(({ directory }) => directory)).toEqual(["."]);
		expect(scan.evidence.map(({ provenance }) => provenance)).toEqual([
			{ kind: "source", file: "Dockerfile", line: 1, sha256: sha("Dockerfile") },
			{ kind: "source", file: "compose.yaml", line: 1, sha256: sha("compose.yaml") },
			{ kind: "source", file: "package.json", line: 1, sha256: sha("package.json") },
			{ kind: "source", file: "infra/main.tf", line: 1, sha256: sha("infra/main.tf") },
			{ kind: "source", file: "infra/chart/Chart.yaml", line: 1, sha256: sha("infra/chart/Chart.yaml") },
			{ kind: "source", file: "infra/k8s/app.yaml", line: 2, sha256: sha("infra/k8s/app.yaml") },
		]);
		expect(JSON.stringify(scan)).not.toContain(marker);
	});

	it("does not follow symlinks, hard links, hidden directories, vendor trees, or manifest references", async () => {
		const foreign = await fixture({ "package.json": '{"name":"separate"}', "go.mod": "module other.test/module\n" });
		const directory = await fixture({
			"Cargo.toml": `[workspace]\nmembers = ["${foreign}"]\n`,
			"node_modules/vendor/package.json": '{"name":"vendor"}',
			".private/package.json": '{"name":"hidden"}',
		});
		await symlink(join(foreign, "package.json"), join(directory, "package.json"), "file");
		await symlink(foreign, join(directory, "linked"), "junction");
		await link(join(foreign, "go.mod"), join(directory, "go.mod"));
		const scan = await scanWorkspaceManifests(directory);
		expect(scan.modules).toEqual([{ directory: ".", title: "Workspace", evidenceIds: [scan.evidence[0].id] }]);
		expect(scan.evidence).toHaveLength(1);
		expect(scan.warnings).toHaveLength(2);
		expect(JSON.stringify(scan)).not.toContain(foreign);
	});

	it("skips oversized files and multiline text posing as manifest declarations", async () => {
		const directory = await fixture({
			"package.json": JSON.stringify({ name: "oversize", value: "x".repeat(129 * 1_024) }),
			"ignored/Cargo.toml": '[other]\ntext = """\n[package]\nname = "not-a-manifest"\n"""\n',
			"ignored/pyproject.toml": "# no project metadata\n",
			"actual/Cargo.toml": '[package]\ndescription = """\nname = "not-a-name"\n"""\nname = "actual"\n',
			"go/go.mod": 'module "https://fixture.invalid/"\n',
			"invalid/package.json": '{"name":"broken",}',
		});
		const scan = await scanWorkspaceManifests(directory);
		expect(scan.modules.map(({ title }) => title)).toEqual(["actual"]);
		expect(scan.evidence[0].provenance).toMatchObject({ file: "actual/Cargo.toml", line: 5 });
		expect(scan.warnings).toEqual(["Skipped manifest or deployment files that exceeded the byte limits."]);
	});

	it("caps the number of candidate reads in sorted scan order", async () => {
		const files = Object.fromEntries(
			Array.from({ length: 1_028 }, (_, i) => [
				`modules/m${String(1_027 - i).padStart(4, "0")}/package.json`,
				'{"name":"service"}',
			]),
		);
		const scan = await scanWorkspaceManifests(await fixture(files));
		expect(scan.modules).toHaveLength(1_024);
		expect(scan.evidence).toHaveLength(1_024);
		expect(scan.modules[0].directory).toBe("modules/m0000");
		expect(scan.modules.at(-1)?.directory).toBe("modules/m1023");
		expect(scan.warnings).toEqual(["Workspace entry, file count or read budget reached; scan may be incomplete."]);
	});

	it("limits traversal depth without exposing absolute paths in warnings", async () => {
		const deep = Array.from({ length: 15 }, (_, i) => `sub${i}`).join("/");
		const directory = await fixture({ [`${deep}/package.json`]: '{"name":"deep"}' });
		const scan = await scanWorkspaceManifests(directory);
		expect(scan.modules).toEqual([]);
		expect(scan.evidence).toEqual([]);
		expect(scan.warnings).toEqual(["Workspace directory depth or count limit reached; scan may be incomplete."]);
	});

	it("applies nested .gitignore rules during the scan", async () => {
		const directory = await fixture({
			".gitignore": "generated/\n*.local\n",
			"services/.gitignore": "/legacy\n!keep.local\n",
			"generated/package.json": '{"name":"generated"}',
			"services/legacy/package.json": '{"name":"legacy"}',
			"services/api/package.json": '{"name":"api"}',
			"services/api/legacy/package.json": '{"name":"nested-legacy"}',
		});
		const scan = await scanWorkspaceManifests(directory);
		expect(scan.modules.map(({ directory }) => directory)).toEqual(["services/api", "services/api/legacy"]);
	});
});

describe("gitignore matching", () => {
	it("keeps gitignore wildcard, anchoring, directory, negation, and double-asterisk semantics", () => {
		const matcher = createGitIgnoreMatcher(
			[
				"# comment",
				"*.log",
				"!keep.log",
				"build/",
				"/root-only",
				"docs/*.md",
				"**/cache",
				"assets/**",
				"a/**/z",
				"x?z",
				"lit[1].txt",
				"\\#hash",
				"trailing   ",
			].join("\n"),
		);
		const cases: [string, boolean, boolean][] = [
			["app.log", false, true],
			["src/deep/app.log", false, true],
			["keep.log", false, false],
			["build", true, true],
			["build", false, false],
			["src/build", true, true],
			["root-only", false, true],
			["src/root-only", false, false],
			["docs/readme.md", false, true],
			["docs/sub/readme.md", false, false],
			["cache", true, true],
			["a/b/cache", true, true],
			["assets", true, false],
			["assets/img/logo.png", false, true],
			["a/z", false, true],
			["a/b/c/z", false, true],
			["a/z/x", false, false],
			["xyz", false, true],
			["xz", false, false],
			["lit[1].txt", false, true],
			["lit1.txt", false, false],
			["#hash", false, true],
			["trailing", false, true],
			["notes.txt", false, false],
		];
		for (const [path, isDirectory, ignored] of cases) {
			expect([path, isDirectory, matcher(path, isDirectory)]).toEqual([path, isDirectory, ignored]);
		}
	});

	it("matches hostile repository rules against long names in linear time", () => {
		const rules = ["*a*a*a*a*a*a*a*b", "**/*a*a*a*a*a*a*a*a*a*a*a*b/**/c", "a/**/**/**/**/**/**/**/**/b"];
		const matcher = createGitIgnoreMatcher(rules.join("\n"));
		const name = "a".repeat(96);
		const deep = Array.from({ length: 12 }, () => "a".repeat(90)).join("/");
		const started = performance.now();
		for (let i = 0; i < 20; i++) {
			expect(matcher(name, false)).toBe(false);
			expect(matcher(`${name}/${name}`, true)).toBe(false);
			expect(matcher(deep, false)).toBe(false);
		}
		expect(performance.now() - started).toBeLessThan(100);
		expect(matcher(`${"a".repeat(60)}b`, false)).toBe(true);
	});
});
