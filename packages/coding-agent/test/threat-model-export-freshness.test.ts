import { createHash } from "node:crypto";
import { appendFile, cp, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { fauxAssistantMessage } from "@earendil-works/pi-ai";
import { afterEach, describe, expect, it, vi } from "vitest";
import threatModelExtension from "../src/extensions/threat-model/index.ts";
import { WorkspaceStore } from "../src/threat-model/workspace/store.ts";
import { createHarness, createTestUiContext } from "./suite/harness.ts";

const cleanups: Array<() => void | Promise<void>> = [];

afterEach(async () => {
	for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
	vi.unstubAllEnvs();
});

describe("threat-model export freshness", () => {
	it("hashes cited scanner sources and marks them stale in an export after the source changes", async () => {
		const base = await realpath(await mkdtemp(join(tmpdir(), "pi-threat-model-export-")));
		cleanups.push(() => rm(base, { recursive: true, force: true }));
		const agentDir = join(base, "agent");
		vi.stubEnv("PI_CODING_AGENT_DIR", agentDir);
		const harness = await createHarness({ extensionFactories: [threatModelExtension] });
		cleanups.push(harness.cleanup);
		const project = await realpath(harness.tempDir);
		await cp(fileURLToPath(new URL("../../../examples/flow-orders/", import.meta.url)), project, { recursive: true });
		const notices: string[] = [];
		await harness.session.bindExtensions({
			mode: "tui",
			uiContext: createTestUiContext({ notify: (message) => notices.push(message) }),
		});
		const exportMarkdown = async () => {
			await harness.session.prompt("/threat-model export md");
			const path = notices.findLast((notice) => notice.startsWith("Threat model exported to "));
			if (!path) throw new Error(`No export: ${notices.join("\n")}`);
			return readFile(path.slice("Threat model exported to ".length), "utf8");
		};

		// Survey and seed the workspace; the provider error stops drafting at S1.
		harness.setResponses([fauxAssistantMessage([], { stopReason: "error", errorMessage: "offline" })]);
		await harness.session.prompt("/threat-model");
		const store = new WorkspaceStore(
			join(agentDir, "threat-model"),
			createHash("sha256").update(project).digest("hex"),
		);
		const seeded = await store.load();
		const cited = seeded?.workspace.records.evidence.find(
			({ id, provenance }) =>
				id.startsWith("evidence:graph-source:") && provenance.kind === "source" && provenance.sha256 !== undefined,
		);
		if (cited?.provenance.kind !== "source") throw new Error("Expected hashed scanner evidence");
		expect(await exportMarkdown()).not.toContain("source hash changed");

		await appendFile(join(project, cited.provenance.file), "\n// edited after the survey\n");
		const exported = await exportMarkdown();
		expect(exported).toContain("STALE&#58; changed since it was cited &#40;source hash changed&#41;");
	});
});
