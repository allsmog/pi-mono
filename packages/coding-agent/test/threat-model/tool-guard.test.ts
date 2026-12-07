import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
	isModelingToolAllowed,
	isWorkspaceSourceDirectory,
	isWorkspaceSourcePath,
	readSourceSlice,
} from "../../src/threat-model/security/tool-guard.ts";

let temporary: string;
let root: string;

beforeEach(async () => {
	temporary = await realpath(await mkdtemp(join(tmpdir(), "tm-source-")));
	root = join(temporary, "repo");
	await mkdir(root);
});

afterEach(async () => {
	await rm(temporary, { recursive: true, force: true });
});

describe("modeling tool guard", () => {
	it("allows only enumerated names on each surface", () => {
		for (const name of ["tm_read_slice", "tm_list_files", "tm_commit_stage"]) {
			expect(isModelingToolAllowed(name, "stage")).toBe(true);
			expect(isModelingToolAllowed(name, "workbench")).toBe(false);
		}
		for (const name of ["tm_query", "tm_edit", "tm_contest", "tm_drill", "tm_regenerate"]) {
			expect(isModelingToolAllowed(name, "workbench")).toBe(true);
			expect(isModelingToolAllowed(name, "stage")).toBe(false);
		}
		for (const name of ["bash", "read", "tm_query_more", "TM_QUERY", "constructor", "__proto__"]) {
			expect(isModelingToolAllowed(name, "stage")).toBe(false);
			expect(isModelingToolAllowed(name, "workbench")).toBe(false);
		}
	});
});

describe("guarded source slices", () => {
	it("checks root-relative names and credential-like components", () => {
		for (const file of [
			"packages/env/src/index.ts",
			"src/env.ts",
			"src/notes.ts",
			".github/config.yml",
			"app/link rules.md",
		]) {
			expect(isWorkspaceSourcePath(file)).toBe(true);
		}
		for (const file of [
			"../notes.ts",
			"/notes.ts",
			"src/../notes.ts",
			"C:/notes.ts",
			"src\\notes.ts",
			"./notes.ts",
			"src//notes.ts",
			"env",
			"config/env",
			"env.json",
			".env.local",
			".ENV.local",
			".env.ts",
			".git/config",
			"certs/app.pem",
			"src/Credentials/notes.txt",
			"file.ts:",
			"AUX.md",
			".env.",
		]) {
			expect(isWorkspaceSourcePath(file)).toBe(false);
		}
	});

	it("denies common credential stores, state files, and shell histories", () => {
		for (const file of [
			".git-credentials",
			"home/.pgpass",
			"web/.htpasswd",
			"infra/terraform.tfstate",
			"infra/terraform.tfstate.backup",
			"infra/prod.tfvars",
			"infra/prod.auto.tfvars.json",
			".vault-token",
			"gcloud/application_default_credentials.json",
			"deploy/service-account.json",
			"deploy/service_account-prod.json",
			"keys/server.ppk",
			"keys/AuthKey_ABC123.p8",
			".yarnrc.yml",
			".dockercfg",
			"kubeconfig",
			"ops/kubeconfig.yaml",
			"ops/cluster.kubeconfig",
			".kube/config",
			".bash_history",
			".zsh_history",
			".python_history",
			".node_repl_history",
			".psql_history",
			"fish_history",
			".history",
			".boto",
			".s3cfg",
		]) {
			expect([file, isWorkspaceSourcePath(file)]).toEqual([file, false]);
		}
	});

	it("keeps source code whose names only mention secrets or credentials", () => {
		for (const file of [
			"src/credential-provider.ts",
			"src/secrets/manager.ts",
			"src/secrets/index.js",
			"lib/Credentials/store.py",
			"pkg/secret_rotation.go",
			"crates/secrets/src/lib.rs",
			"src/use_history.ts",
		]) {
			expect([file, isWorkspaceSourcePath(file)]).toEqual([file, true]);
		}
		for (const directory of ["src/secrets", "lib/Credentials", "packages/env"]) {
			expect([directory, isWorkspaceSourceDirectory(directory)]).toEqual([directory, true]);
		}
		for (const file of [
			"secrets.json",
			"config/secrets.yaml",
			"config/credentials.ini",
			"src/secrets/prod.env",
			"src/secrets/values.yml",
			"src/Credentials/notes.txt",
			".secrets/loader.ts",
			"src/.env.ts",
			"src/.env/loader.ts",
			".aws/credentials.py",
			"keys/server.key",
		]) {
			expect([file, isWorkspaceSourcePath(file)]).toEqual([file, false]);
		}
		for (const directory of [".secrets", ".kube", ".env.d", "src/../secrets"]) {
			expect([directory, isWorkspaceSourceDirectory(directory)]).toEqual([directory, false]);
		}
	});

	it("returns one-based inclusive lines and hashes the original bytes", async () => {
		const content = "intro\r\nfirst\r\nsecond\r\n";
		await writeFile(join(root, "notes.ts"), content);
		const sha256 = createHash("sha256").update(content).digest("hex");
		await expect(readSourceSlice(root, { file: "notes.ts", line: 2, endLine: 3 })).resolves.toEqual({
			ok: true,
			slice: { file: "notes.ts", line: 2, endLine: 3, sha256, text: "first\nsecond" },
		});
		await expect(readSourceSlice(root, { file: "notes.ts", line: 4 })).resolves.toEqual({
			ok: false,
			reason: "invalid-range",
		});
		await expect(readSourceSlice(root, { file: "notes.ts", line: 3, endLine: 1 })).resolves.toEqual({
			ok: false,
			reason: "invalid-range",
		});
	});

	it("denies directory and file symlinks without returning outside content", async () => {
		await writeFile(join(temporary, "notes.txt"), "Some ordinary notes");
		await symlink(join(temporary, "notes.txt"), join(root, "linked.txt"), "file");
		await symlink(temporary, join(root, "folder"), "dir");
		for (const file of ["folder/notes.txt", "linked.txt", "../notes.txt"]) {
			await expect(readSourceSlice(root, { file, line: 1 })).resolves.toEqual({ ok: false, reason: "path-denied" });
		}
	});

	it("keeps independent bounds for file byte length, slice byte length, and line count", async () => {
		await writeFile(join(root, "big.txt"), "a".repeat(256 * 1024 + 1));
		await writeFile(join(root, "wide.txt"), "界".repeat(6000));
		await writeFile(join(root, "binary.dat"), new Uint8Array([255, 1, 2]));
		await expect(readSourceSlice(root, { file: "big.txt", line: 1 })).resolves.toEqual({
			ok: false,
			reason: "file-too-large",
		});
		await expect(readSourceSlice(root, { file: "wide.txt", line: 1 })).resolves.toEqual({
			ok: false,
			reason: "slice-too-large",
		});
		await expect(readSourceSlice(root, { file: "wide.txt", line: 1, endLine: 101 })).resolves.toEqual({
			ok: false,
			reason: "slice-too-large",
		});
		await expect(readSourceSlice(root, { file: "binary.dat", line: 1 })).resolves.toEqual({
			ok: false,
			reason: "not-text",
		});
	});
});
