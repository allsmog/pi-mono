import type { ModelRecordRef, ThreatModelWorkspace } from "@earendil-works/pi-threat-model";
import { fuzzyMatch } from "@earendil-works/pi-tui";

export type JumpCommand =
	| "Triage"
	| "Scopes"
	| "DFD"
	| "Scenarios"
	| "Mitigations"
	| "Decisions"
	| "Keyboard help"
	| "Export HTML";

type JumpCategory = "scope" | "zone" | "flow" | "threat" | "mitigation" | "contest" | "decision" | "command";

export interface JumpRecord {
	category: Exclude<JumpCategory, "command">;
	scopeId: string;
	ref: ModelRecordRef;
	selection?: { kind: "contest" | "decision"; id: string };
	displayId: string;
	label: string;
	scopeLabel: string;
	parentScopeLabel?: string;
	preview: string;
}

export type JumpEntry = JumpRecord | { category: "command"; command: JumpCommand; label: string; preview: string };

const categories = new Map<string, JumpCategory>([
	["@", "scope"],
	["~", "zone"],
	["#", "flow"],
	["!", "threat"],
	["+", "mitigation"],
	["?", "contest"],
	["=", "decision"],
	[">", "command"],
]);

/** Prepare searchable display text separately from the canonical IDs used to navigate. */
export function buildJumpIndex(
	records: ThreatModelWorkspace["records"],
	commands: readonly JumpCommand[],
	terminalText: (text: string) => string,
): JumpEntry[] {
	const scopeLabels = new Map(records.scopes.map(({ id, title }) => [id, terminalText(title)]));
	const scenarios = new Map(records.scenarios.map((scenario) => [scenario.id, scenario]));
	const targetLabels = new Map<string, string>([
		...records.objectives.map(({ id, title }) => [`objective:${id}`, terminalText(title)] as const),
		...records.scopes.map(({ id, title }) => [`scope:${id}`, scopeLabels.get(id) ?? terminalText(title)] as const),
		...records.trustZones.map(({ id, title }) => [`trust-zone:${id}`, terminalText(title)] as const),
		...records.dataFlows.map(({ id, title }) => [`data-flow:${id}`, terminalText(title)] as const),
		...records.scenarios.map(({ id, title }) => [`scenario:${id}`, terminalText(title)] as const),
		...records.controlObservations.map(
			({ id, control }) => [`control-observation:${id}`, terminalText(control)] as const,
		),
		...records.impactAssessments.map(
			({ id, scenarioId, level }) =>
				[
					`impact-assessment:${id}`,
					`Impact [${level}]: ${terminalText(scenarios.get(scenarioId)?.title ?? scenarioId)}`,
				] as const,
		),
		...records.mitigationPriorities.map(
			({ id, recommendation }) => [`mitigation-priority:${id}`, terminalText(recommendation)] as const,
		),
		...records.evidence.map(({ id, summary }) => [`evidence:${id}`, terminalText(summary)] as const),
	]);
	const targetTitle = (target: ModelRecordRef) => targetLabels.get(`${target.kind}:${target.id}`);
	const record = (
		category: JumpRecord["category"],
		ref: ModelRecordRef,
		id: string,
		scopeId: string,
		label: string,
		preview: string,
		extra?: { selection?: JumpRecord["selection"]; scopeLabel?: string; parentScopeLabel?: string },
	): JumpRecord => ({
		category,
		scopeId,
		ref,
		...(extra?.selection ? { selection: extra.selection } : {}),
		displayId: terminalText(id),
		label,
		scopeLabel: extra?.scopeLabel ?? scopeLabels.get(scopeId) ?? "Unknown scope",
		...(extra?.parentScopeLabel ? { parentScopeLabel: extra.parentScopeLabel } : {}),
		preview: terminalText(preview),
	});
	const recordEntries: JumpRecord[] = [
		...records.scopes.map(({ id, parentId, title, description }) => {
			const label = scopeLabels.get(id) ?? terminalText(title);
			const parentScopeLabel = parentId !== undefined ? scopeLabels.get(parentId) : undefined;
			return record("scope", { kind: "scope", id }, id, id, label, description, {
				scopeLabel: parentScopeLabel ? `${parentScopeLabel} › ${label}` : label,
				parentScopeLabel,
			});
		}),
		...records.trustZones.map(({ id, scopeId, title, trustAssumptions }) =>
			record(
				"zone",
				{ kind: "trust-zone", id },
				id,
				scopeId,
				terminalText(title),
				trustAssumptions[0] ?? "No trust assumptions recorded.",
			),
		),
		...records.dataFlows.map(({ id, scopeId, title, dataCategories }) =>
			record(
				"flow",
				{ kind: "data-flow", id },
				id,
				scopeId,
				terminalText(title),
				dataCategories[0] ?? "No data category recorded.",
			),
		),
		...records.scenarios.map(({ id, scopeId, title, concern }) =>
			record("threat", { kind: "scenario", id }, id, scopeId, terminalText(title), concern),
		),
		...records.mitigationPriorities.flatMap(({ id, scenarioId, recommendation, rationale }) => {
			const scopeId = scenarios.get(scenarioId)?.scopeId;
			return scopeId === undefined
				? []
				: [
						record(
							"mitigation",
							{ kind: "mitigation-priority", id },
							id,
							scopeId,
							terminalText(recommendation),
							rationale,
						),
					];
		}),
		...records.contests.map(({ id, scopeId, target, raisedBy, concern }) => {
			const title = targetTitle(target);
			const text = terminalText(concern);
			return record(
				"contest",
				target,
				id,
				scopeId,
				title ? `${title} · ${text}` : text,
				`${raisedBy} · ${concern}`,
				{ selection: { kind: "contest", id } },
			);
		}),
		...records.decisions.map(({ id, scopeId, target, outcome, decidedBy, rationale }) => {
			const title = targetTitle(target);
			const text = terminalText(rationale);
			return record(
				"decision",
				target,
				id,
				scopeId,
				`[${outcome}] ${title ? `${title} · ${text}` : text}`,
				`${decidedBy} · ${rationale}`,
				{ selection: { kind: "decision", id } },
			);
		}),
	];
	// Disambiguate entries that would otherwise render identically in the same category and scope.
	const titleCounts = new Map<string, number>();
	const titleKey = (entry: JumpRecord) =>
		`${entry.category}\0${entry.label.toLowerCase()}\0${entry.scopeLabel.toLowerCase()}`;
	for (const entry of recordEntries) {
		const key = titleKey(entry);
		titleCounts.set(key, (titleCounts.get(key) ?? 0) + 1);
	}
	for (const entry of recordEntries) {
		if ((titleCounts.get(titleKey(entry)) ?? 0) > 1) {
			entry.label = `${entry.label} (${entry.displayId})`;
		}
	}
	return [
		...recordEntries,
		...commands.map<JumpEntry>((command) => ({
			category: "command",
			command,
			label: command,
			preview:
				command === "Export HTML"
					? "Activate to write the displayed live model or snapshot to private Pi storage."
					: command === "Keyboard help"
						? "Show inspector keybindings."
						: `Open ${command} in this scope.`,
		})),
	];
}

/** Filter by an optional category prefix; prefer canonical ID matches, then titles and scope context. */
export function findJumpEntries(index: readonly JumpEntry[], input: string, scopeId: string): JumpEntry[] {
	const query = input.trim().toLowerCase();
	const category = categories.get(query[0]);
	const term = (category ? query.slice(1) : query).trim();
	const tokens = term ? term.split(/\s+/u).filter(Boolean) : [];
	const ranked: { entry: JumpEntry; bucket: number; exact: number; score: number; locality: number }[] = [];
	for (const entry of index) {
		if (category && category !== entry.category) continue;
		const id = entry.category === "command" ? "" : entry.displayId;
		const scopeLabel = entry.category === "command" ? "" : entry.scopeLabel;
		const locality = entry.category !== "command" && entry.scopeId === scopeId ? 0 : 1;
		if (!tokens.length) {
			// On empty query, surface commands and current-scope entries ahead of other scopes.
			const bucket = !category ? (entry.category === "command" ? 0 : entry.scopeId === scopeId ? 1 : 2) : locality;
			ranked.push({ entry, bucket, exact: 2, score: 0, locality });
			continue;
		}
		let score = 0;
		let matched = true;
		const idLower = id.toLowerCase();
		for (const token of tokens) {
			const labelMatch = fuzzyMatch(token, entry.label);
			const idMatch = id ? fuzzyMatch(token, id) : undefined;
			const scopeMatch = scopeLabel ? fuzzyMatch(token, scopeLabel) : undefined;
			const idScore = idMatch?.matches ? (idLower.startsWith(token) ? idMatch.score - 20 : idMatch.score) : Infinity;
			const tokenScore = Math.min(
				labelMatch.matches ? labelMatch.score : Infinity,
				idScore,
				scopeMatch?.matches ? scopeMatch.score + 60 : Infinity,
			);
			if (tokenScore === Infinity) {
				matched = false;
				break;
			}
			score += tokenScore;
		}
		if (!matched) continue;
		const exact = idLower === term ? 0 : entry.label.toLowerCase() === term ? 1 : 2;
		ranked.push({ entry, bucket: 0, exact, score, locality });
	}
	return ranked
		.sort((a, b) => a.bucket - b.bucket || a.exact - b.exact || a.score - b.score || a.locality - b.locality)
		.map(({ entry }) => entry);
}
