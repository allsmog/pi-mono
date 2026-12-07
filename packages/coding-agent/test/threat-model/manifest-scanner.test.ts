import { createHash } from "node:crypto";
import { link, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { scanWorkspaceManifests } from "../../src/threat-model/scope/manifest-scanner.ts";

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

describe("scanWorkspaceManifests cost on hostile workspaces", () => {
	it("parses crafted manifest lines in linear time", async () => {
		// Before the fix each file took 0.7-4.5 s: lazy or overlapping quantifiers ahead of a failing `$`, and
		// strings rescanned from every escaped quote.
		const n = 60_000;
		const separator = String.fromCharCode(0x2028);
		const directory = await fixture({
			"go/go.mod": `module x${" ".repeat(n)}y\n`,
			"pnpm/pnpm-workspace.yaml": `packages:${" ".repeat(n)}${"a".repeat(n)}${separator}b\n`,
			"inline/Cargo.toml": `[package]\nname = "x"\n[dependencies]\nx = {${"}#".repeat(n / 2)}${separator}\n`,
			"fields/Cargo.toml": `[package]\nname = "y"\n[dependencies]\ny = { a = "${'\\"'.repeat(n / 2)} }\n`,
			"ts/tsconfig.json": `{"a": "${'\\"'.repeat(n / 2)}\n}`,
		});
		const started = performance.now();
		const scan = await scanWorkspaceManifests(directory);
		expect(performance.now() - started).toBeLessThan(1_000);
		expect(scan.modules.map(({ directory, title }) => [directory, title])).toEqual([
			["fields", "y"],
			["inline", "x"],
		]);
	});

	it("stops evaluating hostile .gitignore rules at the scan budget", async () => {
		// Before the fix each check took about 140 ms: 200 files took 28 s, and 100,000 entries would take hours.
		const name = "a".repeat(90);
		const files: Record<string, string> = {
			".gitignore": Array.from({ length: 512 }, (_, i) => `**/*${"a".repeat(40)}b/**/x${i}`).join("\n"),
		};
		for (let i = 0; i < 200; i++) files[`${name}/${name}/${name}/${name}/${name}${i}`] = "";
		const directory = await fixture(files);
		const started = performance.now();
		const scan = await scanWorkspaceManifests(directory);
		expect(performance.now() - started).toBeLessThan(5_000);
		expect(scan.warnings).toContain("Workspace .gitignore evaluation limit reached; scan may be incomplete.");
	});

	it("warns when .gitignore rules exceed the rule limits", async () => {
		const directory = await fixture({
			".gitignore": Array.from({ length: 600 }, (_, i) => `rule${i}`).join("\n"),
			"rule599/package.json": '{"name":"beyond-limit"}',
		});
		const scan = await scanWorkspaceManifests(directory);
		expect(scan.modules.map(({ title }) => title)).toEqual(["beyond-limit"]);
		expect(scan.warnings).toContain(
			"Some .gitignore rules exceeded the rule limits and were not applied; scan may include ignored files.",
		);
	});
});
