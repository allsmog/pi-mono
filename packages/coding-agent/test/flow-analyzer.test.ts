import { mkdirSync, writeFileSync } from "node:fs";
import { link, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { analyzeProject } from "../src/flow/analyzer.ts";
import type { FlowGraph } from "../src/flow/types.ts";

describe("project flow analyzer", () => {
	let project: string;
	const temporaryDirectories: string[] = [];

	beforeEach(async () => {
		project = await mkdtemp(join(tmpdir(), "pi-flow-test-"));
		temporaryDirectories.push(project);
	});

	afterEach(async () => {
		for (const directory of temporaryDirectories.splice(0)) await rm(directory, { recursive: true, force: true });
	});

	async function write(path: string, content: string): Promise<void> {
		await mkdir(dirname(join(project, path)), { recursive: true });
		await writeFile(join(project, path), content);
	}

	it("finds evidence-backed I/O in a real mixed-language project and keeps imports separate", async () => {
		await write("package.json", JSON.stringify({ name: "flow-fixture", workspaces: ["packages/*"] }));
		await write("packages/api/package.json", JSON.stringify({ name: "@fixture/api" }));
		await write("packages/store/package.json", JSON.stringify({ name: "@fixture/store" }));
		await write("packages/store/src/index.ts", "export const storage = new Map();\n");
		await write(
			"packages/api/src/server.ts",
			[
				'import { readFile, writeFile } from "node:fs/promises";',
				'import { spawn } from "node:child_process";',
				'import { storage } from "@fixture/store";',
				'const config = await readFile("settings.json", "utf8");',
				'await writeFile("cache.json", config);',
				'await fetch("https://example.invalid/api", { body: config, method: "POST" });',
				'spawn("worker", [config]);',
				'process.stdin.on("data", (input) => storage.set("last", input));',
				"process.stdout.write(config);",
				"const mode = process.env.APP_MODE;",
			].join("\n"),
		);
		await write(
			"workers/task.py",
			[
				"import requests",
				"import subprocess",
				"from pathlib import Path",
				'payload = Path("input.txt").read_text()',
				'requests.post("https://example.invalid", data=payload)',
				'subprocess.run(["worker", payload])',
				'with open("output.txt", "w") as out:',
				"    out.write(payload)",
				"print(payload)",
			].join("\n"),
		);
		await write(
			"src/engine/main.rs",
			[
				"use std::fs;",
				"use std::process::Command;",
				"fn main() {",
				'    let value = fs::read_to_string("state.txt").unwrap();',
				'    fs::write("next.txt", &value).unwrap();',
				'    Command::new("worker").arg(&value).spawn().unwrap();',
				'    println!("{}", value);',
				"}",
			].join("\n"),
		);

		const graph = await analyzeProject(project);
		expect(graph.project.name).toBe("flow-fixture");
		expect(graph.project.fileCount).toBe(4);
		expect(graph.project.lineCount).toBe(28);
		expect(graph.project.languages).toEqual(["Python", "Rust", "TypeScript"]);
		const api = graph.files.find((file) => file.path === "packages/api/src/server.ts")?.componentId;
		const store = graph.files.find((file) => file.path === "packages/store/src/index.ts")?.componentId;
		expect(graph.edges).toContainEqual(expect.objectContaining({ source: api, target: store, kind: "dependency" }));
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: "host:filesystem", target: api, kind: "read" }),
		);
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: api, target: "host:filesystem", kind: "write" }),
		);
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: api, target: "network:services", kind: "network" }),
		);
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: api, target: "host:processes", kind: "execute" }),
		);
		expect(graph.edges).toContainEqual(expect.objectContaining({ source: "host:stdin", target: api, kind: "input" }));
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: api, target: "host:stdout", kind: "output" }),
		);
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: "host:environment", target: api, kind: "read" }),
		);
		for (const path of ["workers/task.py", "src/engine/main.rs"]) {
			const component = graph.files.find((file) => file.path === path)?.componentId;
			expect(graph.edges.some((edge) => edge.source === component && edge.kind === "write")).toBe(true);
			expect(graph.edges.some((edge) => edge.target === component && edge.kind === "read")).toBe(true);
			expect(graph.edges.some((edge) => edge.source === component && edge.kind === "execute")).toBe(true);
		}
		for (const edge of graph.edges) {
			expect(edge.evidence.length).toBeGreaterThan(0);
			expect(edge.count).toBeGreaterThanOrEqual(edge.evidence.length);
			expect(graph.nodes.some((node) => node.id === edge.source)).toBe(true);
			expect(graph.nodes.some((node) => node.id === edge.target)).toBe(true);
			for (const item of edge.evidence) {
				expect(item.line).toBeGreaterThan(0);
				expect(item.text).not.toBe("");
			}
		}
		expect(graph.edges.find((edge) => edge.source === api && edge.kind === "network")?.evidence[0]).toMatchObject({
			file: "packages/api/src/server.ts",
			line: 6,
		});
		expect(graph.warnings.join(" ")).toContain("not runtime tracing");
	});

	it("honors nested ignore rules and excludes secrets, artifacts, tests and symlinks", async () => {
		await write(".gitignore", "ignored/\nsrc/ignored.ts\n");
		await write(".ignore", "scratch/\n");
		await write(".pi-flowignore", "custom/\n");
		await write("src/.gitignore", "nested.ts\n!ignored.ts\n");
		await write("src/main.ts", "console.log('app');\n");
		await write("src/ignored.ts", "console.log('re-included');\n");
		await write("packages/env/package.json", JSON.stringify({ name: "@fixture/env" }));
		await write("packages/env/src/index.ts", "export const config = {};\n");
		const excluded = [
			"ignored/hidden.ts",
			"scratch/hidden.py",
			"custom/hidden.rs",
			"src/nested.ts",
			".git/hooks/code.ts",
			"node_modules/pkg/code.ts",
			"build/code.ts",
			"dist/code.ts",
			"target/code.rs",
			"tests/code.ts",
			"src/code.test.ts",
			"src/types.d.ts",
			"src/code.generated.ts",
			"src/id_rsa.ts",
			".env.ts",
			"examples/example.ts",
			"tmp/scratch.ts",
		];
		for (const path of excluded) await write(path, "fetch('https://should-not-appear.invalid');\n");
		const outside = await mkdtemp(join(tmpdir(), "pi-flow-outside-"));
		temporaryDirectories.push(outside);
		await writeFile(join(outside, "external.ts"), "console.log('outside');");
		await symlink(outside, join(project, "linked-directory"), "dir");
		await symlink(join(outside, "external.ts"), join(project, "linked-file.ts"));
		const graph = await analyzeProject(project);
		expect(graph.files.map((file) => file.path)).toEqual([
			"packages/env/src/index.ts",
			"src/ignored.ts",
			"src/main.ts",
		]);
		expect(graph.project.fileCount).toBe(3);
		expect(graph.project.lineCount).toBe(3);
		expect(graph.nodes.some((node) => node.label === "Env")).toBe(true);
		expect(graph.edges.some((edge) => edge.kind === "network")).toBe(false);
	});

	it("does not confuse comments, documentation or generated-code strings with runtime calls", async () => {
		await write(
			"src/content.ts",
			[
				'import { writeFile } from "node:fs/promises";',
				'// fetch("https://example.invalid");',
				'/* process.stdout.write("example"); */',
				"const code = \"writeFile('a', 'b')\";",
				'const template = `fetch("https://example.invalid"); process.stdin.read();`;',
				"const description = \"from '../fake'\";",
			].join("\n"),
		);
		await write(
			"src/content.py",
			'"""\nprint("documentation")\nrequests.get("https://example.invalid")\n"""\n# open("x", "w")\n',
		);
		const graph = await analyzeProject(project);
		expect(graph.edges).toEqual([]);
		expect(graph.nodes.every((node) => node.boundary === "project")).toBe(true);
	});

	it("resolves relative source imports and Python modules across components", async () => {
		await write("src/api/main.ts", 'import { load } from "../store/index.js";\nload();\n');
		await write("src/store/index.ts", "export function load() { return 1; }\n");
		await write("api/worker.py", "from store.repository import load\nload()\n");
		await write("store/repository.py", "def load():\n    return 1\n");
		await write("apps/web/package.json", JSON.stringify({ name: "@fixture/web" }));
		await write("apps/web/src/index.ts", "export const app = {};\n");
		await write("apps/web/plugins/map/package.json", JSON.stringify({ name: "@fixture/map" }));
		await write("apps/web/plugins/map/src/index.ts", "export const plugin = {};\n");
		const graph = await analyzeProject(project);
		expect(graph.edges.filter((edge) => edge.kind === "dependency")).toHaveLength(2);
		expect(graph.edges.every((edge) => edge.kind === "dependency")).toBe(true);
		expect(graph.nodes.find((node) => node.label === "Web")?.files).toHaveLength(2);
	});

	it("bounds individual reads and identifies an empty or unsupported project honestly", async () => {
		await write("oversized.ts", " ".repeat(512 * 1024 + 1));
		await write("binary.ts", "\0fetch('https://example.invalid')");
		await write("README.md", "A project without supported application source.");
		const graph = await analyzeProject(project);
		expect(graph.project.fileCount).toBe(0);
		expect(graph.nodes).toEqual([]);
		expect(graph.edges).toEqual([]);
		expect(graph.warnings).toContain("Skipped 1 source file larger than 256 KiB (the per-file read limit).");
		expect(graph.warnings).toContain("Skipped 1 source file with binary or non-UTF-8 content.");
		expect(graph.warnings.join(" ")).toContain("No supported application source");
	});

	it("keeps a bounded overview and stable identifiers when many components exist", async () => {
		for (let index = 0; index < 25; index++)
			await write(`src/component-${index}/index.ts`, `console.log(${index});\n`);
		const first = await analyzeProject(project);
		const second = await analyzeProject(project);
		expect(first.nodes.filter((node) => node.boundary === "project")).toHaveLength(18);
		expect(first.files).toHaveLength(25);
		expect(first.nodes.map((node) => node.id)).toEqual(second.nodes.map((node) => node.id));
		expect(first.edges).toEqual(second.edges);
		expect(first.warnings.join(" ")).toContain("Other");
	});

	it("limits evidence samples without losing occurrence counts and redacts common credential literals", async () => {
		await write(
			"src/client.ts",
			Array.from(
				{ length: 14 },
				(_, index) =>
					`const password${index ? "" : " "} = "fixture-secret"; fetch("https://example.invalid?token=fixture-token");`,
			).join("\n"),
		);
		const graph = await analyzeProject(project);
		const network = graph.edges.find((edge) => edge.kind === "network");
		expect(network?.count).toBe(14);
		expect(network?.evidence).toHaveLength(8);
		expect(JSON.stringify(network)).not.toContain("fixture-secret");
		expect(JSON.stringify(network)).not.toContain("fixture-token");
	});

	it("masks Rust zero-hash raw strings and JS/TS regex literals without swallowing subsequent I/O", async () => {
		await write(
			"src/raw/main.rs",
			[
				"use std::fs;",
				"fn main() {",
				'    let path = r"C:\\fixtures\\";',
				'    let ignored = r"Command::new(noop)";',
				"    let data = fs::read_to_string(path).unwrap();",
				'    println!("{}{}", data, ignored);',
				"}",
			].join("\n"),
		);
		await write(
			"src/regex/client.ts",
			[
				'const quotePattern = /"/g;',
				'const fakeCall = /fetch\\("https:\\/\\/fake\\.invalid"\\)/;',
				"const text = quotePattern.source + fakeCall.source;",
				'await fetch("https://example.invalid/after-regex", { body: text, method: "POST" });',
			].join("\n"),
		);
		await write("packages/env/package.json", JSON.stringify({ name: "@fixture/env" }));
		await write("packages/env/src/index.ts", 'export const ok = fetch("https://example.invalid/env-pkg");\n');
		await write(".env.ts", 'fetch("https://should-not-scan.invalid/dotenv");\n');
		await write("id_ed25519.ts", 'fetch("https://should-not-scan.invalid/key");\n');
		await write("packages/env/src/id_rsa.ts", 'fetch("https://should-not-scan.invalid/nested-key");\n');

		const graph = await analyzeProject(project);
		expect(graph.files.map((file) => file.path)).toEqual([
			"packages/env/src/index.ts",
			"src/raw/main.rs",
			"src/regex/client.ts",
		]);
		const rustComponent = graph.files.find((file) => file.path === "src/raw/main.rs")?.componentId;
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: "host:filesystem", target: rustComponent, kind: "read" }),
		);
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: rustComponent, target: "host:stdout", kind: "output" }),
		);
		expect(graph.edges.some((edge) => edge.source === rustComponent && edge.kind === "execute")).toBe(false);

		const regexComponent = graph.files.find((file) => file.path === "src/regex/client.ts")?.componentId;
		const regexNetwork = graph.edges.find((edge) => edge.source === regexComponent && edge.kind === "network");
		expect(regexNetwork?.count).toBe(1);
		expect(regexNetwork?.evidence[0]).toMatchObject({ file: "src/regex/client.ts", line: 4 });

		const envComponent = graph.files.find((file) => file.path === "packages/env/src/index.ts")?.componentId;
		expect(graph.edges).toContainEqual(
			expect.objectContaining({ source: envComponent, target: "network:services", kind: "network" }),
		);
	});

	function edgesFor(graph: FlowGraph, path: string): FlowGraph["edges"] {
		const component = graph.files.find((file) => file.path === path)?.componentId;
		expect(component).toBeDefined();
		return graph.edges.filter(
			(edge) => edge.kind !== "dependency" && (edge.source === component || edge.target === component),
		);
	}

	function stable(graph: FlowGraph): unknown {
		return { ...graph, project: { ...graph.project, scannedAt: "", durationMs: 0 } };
	}

	it("truncates at the file limit deterministically, keeping the first files in sorted traversal order", async () => {
		// A deep early directory must keep its slots even though a flat later sibling is listed and read faster.
		const deep = join(project, "src", "a", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8");
		mkdirSync(deep, { recursive: true });
		for (let file = 0; file < 200; file++)
			writeFileSync(join(deep, `f${String(file).padStart(3, "0")}.ts`), `export const v = ${file};\n`);
		for (let directory = 0; directory < 150; directory++) {
			const path = join(project, "src", "b", `d${String(directory).padStart(3, "0")}`);
			mkdirSync(path, { recursive: true });
			for (let file = 0; file < 100; file++)
				writeFileSync(join(path, `f${String(file).padStart(2, "0")}.ts`), `export const v = ${file};\n`);
		}
		const first = await analyzeProject(project);
		const second = await analyzeProject(project);
		const count = (prefix: string) => first.files.filter((file) => file.path.startsWith(prefix)).length;
		expect(first.project.fileCount).toBe(15_000);
		expect(count("src/a/")).toBe(200);
		expect(count("src/b/d147/")).toBe(100);
		expect(count("src/b/d148/") + count("src/b/d149/")).toBe(0);
		expect(first.warnings.join(" ")).toContain("Scan limit reached");
		expect(stable(second)).toEqual(stable(first));
	}, 60_000);

	it("scans the first 8,192 sorted names of an oversized directory instead of skipping it", async () => {
		const directory = join(project, "src", "many");
		mkdirSync(directory, { recursive: true });
		for (let file = 0; file < 8_200; file++)
			writeFileSync(join(directory, `f${String(file).padStart(4, "0")}.ts`), "export {};\n");
		const graph = await analyzeProject(project);
		expect(graph.project.fileCount).toBe(8_192);
		expect(graph.files.at(-1)?.path).toBe("src/many/f8191.ts");
		expect(graph.warnings.join(" ")).toContain("only their first 8,192 names in sorted order");
	}, 60_000);

	it("reads hard-linked source files that stay under the project root", async () => {
		await write("src/original.ts", 'await fetch("https://example.invalid/linked");\n');
		await link(join(project, "src/original.ts"), join(project, "src/linked.ts"));
		const graph = await analyzeProject(project);
		expect(graph.files.map((file) => file.path)).toEqual(["src/linked.ts", "src/original.ts"]);
		expect(graph.warnings.join(" ")).not.toContain("Skipped");
	});

	it("excludes build-output names only beside a manifest, and dependency directories everywhere", async () => {
		await write("package.json", JSON.stringify({ name: "layout" }));
		await write("packages/lib/package.json", JSON.stringify({ name: "@layout/lib" }));
		const kept = [
			"src/build/index.ts",
			"src/out/render.ts",
			"src/logs/writer.ts",
			"src/temp/units.ts",
			"packages/lib/src/dist/format.ts",
		];
		const excluded = [
			"build/index.ts",
			"logs/x.ts",
			"temp/x.ts",
			"packages/lib/dist/index.ts",
			"packages/lib/out/index.ts",
			"src/node_modules/pkg/index.ts",
			"src/vendor/lib.ts",
		];
		for (const path of [...kept, ...excluded]) await write(path, "export {};\n");
		const graph = await analyzeProject(project);
		expect(graph.files.map((file) => file.path)).toEqual([...kept].sort());
	});

	it("scans source files whose names mention credentials or secrets", async () => {
		await write("src/credential-provider.ts", 'export const load = () => fetch("https://example.invalid/token");\n');
		await write("src/secrets/store.ts", "export const store = new Map();\n");
		const graph = await analyzeProject(project);
		expect(graph.files.map((file) => file.path)).toEqual(["src/credential-provider.ts", "src/secrets/store.ts"]);
		expect(edgesFor(graph, "src/credential-provider.ts").map((edge) => edge.kind)).toEqual(["network"]);
	});

	it("keeps scanning after a backtick or apostrophe in JSX text", async () => {
		await write(
			"src/ui/page.tsx",
			[
				"export function Page() {",
				"  return (",
				'    <main className="page">',
				"      <p>Press ` to open the console. Don't panic.</p>",
				'      <p>The docs say fetch("https://text-only.invalid") here.</p>',
				'      <button onClick={() => fetch("/api/save", { method: "POST" })}>Save</button>',
				"      {items.length > 0 && <List items={items} />}",
				"    </main>",
				"  );",
				"}",
				"const identity = <T,>(value: T) => value;",
				'export const load = () => fetch("https://example.invalid/after-jsx");',
			].join("\n"),
		);
		const graph = await analyzeProject(project);
		const network = edgesFor(graph, "src/ui/page.tsx").find((edge) => edge.kind === "network");
		expect(network?.evidence.map((item) => item.line)).toEqual([6, 12]);
	});

	it("does not treat local modules or unrelated methods as filesystem, server or database I/O", async () => {
		await write(
			"src/refs/reader.ts",
			[
				'import { readFile } from "./refs";',
				'import { parse } from "./http-utils";',
				'import { HttpsProxyAgent } from "https-proxy-agent";',
				"const cache = new Map<string, string>();",
				'const value = cache.get("key") ?? readFile("name");',
				'cache.delete("key");',
				"export const agent = new HttpsProxyAgent(parse(value));",
			].join("\n"),
		);
		await write(
			"src/db/store.ts",
			[
				'import Database from "better-sqlite3";',
				'const db = new Database("app.db");',
				"const pattern = /^(\\w+)=(.*)$/;",
				"export const parse = (line: string) => pattern.exec(line) ?? /x/.exec(line);",
				'db.exec("CREATE TABLE IF NOT EXISTS kv (k TEXT, v TEXT)");',
			].join("\n"),
		);
		const graph = await analyzeProject(project);
		expect(edgesFor(graph, "src/refs/reader.ts")).toEqual([]);
		const database = edgesFor(graph, "src/db/store.ts");
		expect(database.map((edge) => `${edge.kind}:${edge.count}`)).toEqual(["write:1"]);
		expect(database[0]?.evidence[0]?.line).toBe(5);
	});

	it("keeps real server, filesystem and route declarations", async () => {
		await write(
			"src/web/app.ts",
			[
				'import express from "express";',
				'import { readFile } from "node:fs/promises";',
				"const app = express();",
				'app.get("/health", async (_req, res) => res.send(await readFile("status.txt", "utf8")));',
				"app.listen(3000);",
			].join("\n"),
		);
		await write(
			"src/api/server.ts",
			[
				'import Fastify from "fastify";',
				"const instance = Fastify();",
				'instance.post("/orders", async () => ({}));',
			].join("\n"),
		);
		await write("src/raw/main.ts", 'import { createServer } from "node:http";\ncreateServer(() => {});\n');
		await write(
			"service/app.py",
			'from flask import Flask\napp = Flask(__name__)\n@app.route("/")\ndef index():\n    return "ok"\n',
		);
		const graph = await analyzeProject(project);
		const incoming = (path: string) =>
			edgesFor(graph, path)
				.find((edge) => edge.source === "network:clients")
				?.evidence.map((item) => item.line);
		expect(incoming("src/web/app.ts")).toEqual([4, 5]);
		expect(incoming("src/api/server.ts")).toEqual([3]);
		expect(incoming("src/raw/main.ts")).toEqual([2]);
		expect(incoming("service/app.py")).toEqual([3]);
		expect(edgesFor(graph, "src/web/app.ts").some((edge) => edge.source === "host:filesystem")).toBe(true);
	});

	describe("cost on hostile source and ignore files", () => {
		it("scans crafted source lines in linear time", async () => {
			// Before the fix, at n = 128,000 each file took 1-25 s (about 66 s in total); the 4,000-character
			// secret-assignment line alone took 2 s and grew cubically.
			const n = 128_000;
			await write("src/secret.ts", `console.log(1); ${"token".repeat(800)}`);
			await write("src/url.ts", `console.log(1); ${"a.".repeat(n / 2)}a://x`);
			await write("src/route.ts", `import express from "express";\n${"a$".repeat(n / 2)}\n`);
			await write("src/database.ts", `import db from "sqlite";\n${"a$".repeat(n / 2)} x.exec(\n`);
			await write("src/open.ts", `import fs from "node:fs";\n${"open(".repeat(n / 5)}\n`);
			await write("src/regex.ts", "/[".repeat(n / 2));
			await write("src/imports.ts", 'import"a";'.repeat(n / 10));
			await write("tool/open.py", "open(".repeat(n / 5));
			await write("tool/strings.py", `"${'\\"'.repeat(n / 2)}`);
			await write("crate/raw.rs", 'r#"'.repeat(n / 3));
			await write("crate/strings.rs", `"${'\\"'.repeat(n / 2)}`);
			const started = performance.now();
			const graph = await analyzeProject(project);
			expect(performance.now() - started).toBeLessThan(3_000);
			expect(graph.project.fileCount).toBe(11);
		});

		it("matches repeated `**/` ignore segments in linear time", async () => {
			// With the ignore package this scan took 4 s at depth 20 and grows about threefold every two levels.
			await write(".gitignore", `a/${"**/".repeat(12)}b\n`);
			await write(`${Array.from({ length: 24 }, () => "a").join("/")}/main.ts`, "console.log(1);\n");
			const started = performance.now();
			const graph = await analyzeProject(project);
			expect(performance.now() - started).toBeLessThan(1_000);
			expect(graph.project.fileCount).toBe(1);
		});

		it("stops evaluating hostile ignore rules at the scan budget", async () => {
			const name = "a".repeat(200);
			await write(".gitignore", Array.from({ length: 512 }, (_, i) => `**/*${"a".repeat(90)}b/**/x${i}`).join("\n"));
			for (let i = 0; i < 50; i++) await write(`${name}/${name}/${name}/${name}/${name}${i}.ts`, "");
			const started = performance.now();
			const graph = await analyzeProject(project);
			expect(performance.now() - started).toBeLessThan(5_000);
			expect(graph.warnings).toContain("Ignore-rule evaluation limit reached. This overview is partial.");
		});
	});
});
