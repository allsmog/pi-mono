import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type {
	ExtensionAPI,
	ExtensionCommandContext,
	ExtensionContext,
	SessionShutdownEvent,
	SessionStartEvent,
} from "../src/core/extensions/types.ts";
import dataFlowExtension from "../src/extensions/data-flow/index.ts";
import { showProjectFlow } from "../src/flow/tui.ts";

vi.mock("../src/flow/tui.ts", () => ({ showProjectFlow: vi.fn() }));

let project: string;

function harness(flag = false, confirm = true) {
	type Event = SessionStartEvent | SessionShutdownEvent;
	const commands = new Map<string, Parameters<ExtensionAPI["registerCommand"]>[1]>();
	const handlers = new Map<string, (event: Event, ctx: ExtensionContext) => Promise<void>>();
	const api = {
		registerFlag: vi.fn(),
		getFlag: () => flag,
		registerCommand: (name: string, command: Parameters<ExtensionAPI["registerCommand"]>[1]) => {
			commands.set(name, command);
		},
		on: (event: string, handler: (event: Event, ctx: ExtensionContext) => Promise<void>) => {
			handlers.set(event, handler);
		},
	} as unknown as ExtensionAPI;
	// The extension uses only these context fields; missing agent APIs must never be called.
	const ctx = {
		cwd: project,
		mode: "tui",
		hasUI: true,
		ui: { notify: vi.fn(), confirm: vi.fn(async () => confirm) },
	} as unknown as ExtensionCommandContext;
	dataFlowExtension(api);
	const flow = (args = "") => commands.get("flow")?.handler(args, ctx);
	const shutdown = () => handlers.get("session_shutdown")?.({ type: "session_shutdown", reason: "quit" }, ctx);
	const start = () => handlers.get("session_start")?.({ type: "session_start", reason: "startup" }, ctx);
	return { api, ctx, flow, shutdown, start };
}

async function commitAnalysis(): Promise<void> {
	await mkdir(join(project, ".codeboarding"));
	await writeFile(join(project, ".codeboarding", "analysis.json"), "{}");
}

describe("built-in project flow extension", () => {
	beforeEach(async () => {
		vi.clearAllMocks();
		vi.mocked(showProjectFlow).mockResolvedValue(undefined);
		project = await realpath(await mkdtemp(join(tmpdir(), "pi-flow-extension-")));
	});

	afterEach(async () => {
		await rm(project, { recursive: true, force: true });
	});

	test("registration and normal session startup open nothing", async () => {
		const { api, start } = harness();
		expect(api.registerFlag).toHaveBeenCalledWith("flow", expect.objectContaining({ default: false }));
		await start();
		await new Promise((resolve) => setTimeout(resolve, 5));
		expect(showProjectFlow).not.toHaveBeenCalled();
	});

	test("/flow without a committed analysis opens the quick scan without asking", async () => {
		const { ctx, flow } = harness();
		await flow();
		expect(showProjectFlow).toHaveBeenCalledWith(ctx, "quick", expect.any(AbortSignal));
		expect(ctx.ui.confirm).not.toHaveBeenCalled();
	});

	test("/flow loads a committed analysis only after confirmation, once per project and session", async () => {
		await commitAnalysis();
		const { ctx, flow, shutdown } = harness();
		await flow();
		expect(ctx.ui.confirm).toHaveBeenCalledOnce();
		expect(vi.mocked(ctx.ui.confirm).mock.calls[0][1]).toContain(".codeboarding/analysis.json");
		expect(showProjectFlow).toHaveBeenLastCalledWith(ctx, "codeboarding", expect.any(AbortSignal));
		await flow();
		expect(ctx.ui.confirm).toHaveBeenCalledOnce();
		expect(showProjectFlow).toHaveBeenLastCalledWith(ctx, "codeboarding", expect.any(AbortSignal));
		await shutdown();
		await flow();
		expect(ctx.ui.confirm).toHaveBeenCalledTimes(2);
	});

	test("declining the committed analysis falls back to the quick scan and asks again next time", async () => {
		await commitAnalysis();
		const { ctx, flow } = harness(false, false);
		await flow();
		expect(showProjectFlow).toHaveBeenLastCalledWith(ctx, "quick", expect.any(AbortSignal));
		await flow();
		expect(ctx.ui.confirm).toHaveBeenCalledTimes(2);
		expect(showProjectFlow).toHaveBeenLastCalledWith(ctx, "quick", expect.any(AbortSignal));
	});

	test("an approval does not carry over to another project", async () => {
		await commitAnalysis();
		const { ctx, flow } = harness();
		await flow();
		const other = await realpath(await mkdtemp(join(tmpdir(), "pi-flow-extension-")));
		try {
			await mkdir(join(other, ".codeboarding"));
			await writeFile(join(other, ".codeboarding", "analysis.json"), "{}");
			ctx.cwd = other;
			await flow();
			expect(ctx.ui.confirm).toHaveBeenCalledTimes(2);
		} finally {
			await rm(other, { recursive: true, force: true });
		}
	});

	test("/flow quick never asks about or loads a committed analysis", async () => {
		await commitAnalysis();
		const { ctx, flow } = harness();
		await flow("quick");
		expect(showProjectFlow).toHaveBeenCalledWith(ctx, "quick", expect.any(AbortSignal));
		expect(ctx.ui.confirm).not.toHaveBeenCalled();
	});

	test.each(["web", "static", "full", "close"])("/flow %s is not a command", async (subcommand) => {
		const { ctx, flow } = harness();
		await flow(subcommand);
		expect(showProjectFlow).not.toHaveBeenCalled();
		expect(ctx.ui.notify).toHaveBeenCalledWith("Usage: /flow or /flow quick", "warning");
	});

	test.each(["rpc", "print", "json"] as const)("/flow refuses in non-interactive %s mode", async (mode) => {
		await commitAnalysis();
		const { ctx, flow } = harness();
		ctx.mode = mode;
		await flow();
		expect(ctx.ui.confirm).not.toHaveBeenCalled();
		expect(showProjectFlow).not.toHaveBeenCalled();
		expect(ctx.ui.notify).toHaveBeenCalledWith("/flow requires an interactive Pi terminal.", "warning");
	});

	test("--flow opens the screen only in an interactive TUI session, never RPC", async () => {
		const { ctx, start, shutdown } = harness(true);
		ctx.mode = "rpc";
		await start();
		await new Promise((resolve) => setTimeout(resolve, 5));
		expect(showProjectFlow).not.toHaveBeenCalled();
		ctx.mode = "tui";
		await start();
		await vi.waitFor(() => expect(showProjectFlow).toHaveBeenCalledWith(ctx, "quick", expect.any(AbortSignal)));
		await shutdown();
	});

	test("--flow does not hold up session_start while the flow screen stays open", async () => {
		const { start, shutdown } = harness(true);
		// The screen stays open until the user leaves it.
		vi.mocked(showProjectFlow).mockImplementationOnce(
			(_ctx, _mode, signal) =>
				new Promise<void>((resolve) => {
					signal?.addEventListener("abort", () => resolve(), { once: true });
				}),
		);
		let finished = false;
		void start()?.then(() => {
			finished = true;
		});
		await vi.waitFor(() => expect(showProjectFlow).toHaveBeenCalledOnce());
		expect(finished).toBe(true);
		await shutdown();
		expect(vi.mocked(showProjectFlow).mock.calls[0][2]?.aborted).toBe(true);
	});

	test("shutdown before the deferred --flow screen opens cancels it", async () => {
		const { start, shutdown } = harness(true);
		await start();
		await shutdown();
		await new Promise((resolve) => setTimeout(resolve, 5));
		expect(showProjectFlow).not.toHaveBeenCalled();
	});

	test("shutdown while the confirmation is open leaves no approval and opens nothing", async () => {
		await commitAnalysis();
		const { ctx, flow, shutdown } = harness();
		let answer: ((value: boolean) => void) | undefined;
		vi.mocked(ctx.ui.confirm).mockImplementationOnce(
			() =>
				new Promise<boolean>((resolve) => {
					answer = resolve;
				}),
		);
		const opening = flow();
		await vi.waitFor(() => expect(ctx.ui.confirm).toHaveBeenCalledOnce());
		await shutdown();
		answer?.(true);
		await opening;
		expect(showProjectFlow).not.toHaveBeenCalled();
		await flow();
		expect(ctx.ui.confirm).toHaveBeenCalledTimes(2);
	});
});
