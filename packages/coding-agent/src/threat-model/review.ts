import { randomUUID } from "node:crypto";
import { type Static, Type } from "typebox";
import { ClosedObject, IdListSchema, IdSchema, TextSchema } from "./architecture.ts";
import { summarizeContestReview } from "./risk/prioritizer.ts";
import type { ModelRecords, ThreatModelWorkspace } from "./workspace.ts";

/** References a model record for discussion, review, or UI selection. */
export const ModelRecordRefSchema = Type.Object(
	{
		kind: Type.Union([
			Type.Literal("objective"),
			Type.Literal("scope"),
			Type.Literal("trust-zone"),
			Type.Literal("data-flow"),
			Type.Literal("scenario"),
			Type.Literal("control-observation"),
			Type.Literal("impact-assessment"),
			Type.Literal("mitigation-priority"),
			Type.Literal("evidence"),
		]),
		id: IdSchema,
	},
	ClosedObject,
);
export type ModelRecordRef = Static<typeof ModelRecordRefSchema>;

/** A recorded disagreement or request for better evidence about an architectural claim. */
export const ContestRecordSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		target: ModelRecordRefSchema,
		raisedBy: TextSchema,
		raisedAt: TextSchema,
		concern: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type ContestRecord = Static<typeof ContestRecordSchema>;

/** An attributed review outcome; an optional contestId links the decision to a disagreement. */
export const DecisionRecordSchema = Type.Object(
	{
		id: IdSchema,
		scopeId: IdSchema,
		target: ModelRecordRefSchema,
		contestId: Type.Optional(IdSchema),
		decidedBy: TextSchema,
		decidedAt: TextSchema,
		outcome: Type.Union([
			Type.Literal("accept"),
			Type.Literal("revise"),
			Type.Literal("defer"),
			Type.Literal("reject"),
		]),
		rationale: TextSchema,
		evidenceIds: IdListSchema,
	},
	ClosedObject,
);
export type DecisionRecord = Static<typeof DecisionRecordSchema>;

/** The workspace collection that holds each kind of model record. */
export const recordCollections = {
	objective: "objectives",
	scope: "scopes",
	"trust-zone": "trustZones",
	"data-flow": "dataFlows",
	scenario: "scenarios",
	"control-observation": "controlObservations",
	"impact-assessment": "impactAssessments",
	"mitigation-priority": "mitigationPriorities",
	evidence: "evidence",
} as const satisfies Record<ModelRecordRef["kind"], keyof ModelRecords>;

/**
 * A human review action. Hosts build these from a person's input only; model tools never produce them, so a model
 * cannot accept, reject, or defer a record on a person's behalf. `note` is the rationale; reject and revise need one.
 */
export type ReviewAction =
	| { kind: "accept" | "defer"; scopeId: string; target: ModelRecordRef; note?: string }
	| { kind: "reject" | "revise"; scopeId: string; target: ModelRecordRef; note: string }
	| { kind: "resolve"; contestId: string; resolution: "uphold" | "dismiss"; note: string };

/** The person recording a review. The host supplies the name; it is never taken from a model tool. */
export interface Reviewer {
	name: string;
	/** Defaults to the host clock. */
	now?: () => Date;
}

/**
 * Append one attributed decision for a human review action and return the new workspace; history stays append-only.
 * Uphold resolves a contest by requesting a revision of its target; dismiss resolves it by accepting the target.
 */
export function recordReviewAction(
	workspace: ThreatModelWorkspace,
	action: ReviewAction,
	reviewer: Reviewer,
): ThreatModelWorkspace {
	const decidedBy = reviewer.name.trim();
	if (!decidedBy || decidedBy.length > 256) throw new Error("Invalid reviewer name.");
	const decision =
		action.kind === "resolve"
			? contestDecision(workspace.records, action)
			: recordDecision(workspace.records, action);
	const { records } = workspace;
	return {
		...workspace,
		records: {
			...records,
			decisions: [
				...records.decisions,
				{
					id: randomUUID(),
					...decision,
					decidedBy,
					decidedAt: (reviewer.now?.() ?? new Date()).toISOString(),
					evidenceIds: [],
				},
			],
		},
	};
}

type DecisionFields = Pick<DecisionRecord, "scopeId" | "target" | "contestId" | "outcome" | "rationale">;

const missingNote = {
	reject: "Rejecting a record needs a reason.",
	revise: "Requesting a revision needs a note.",
	resolve: "Resolving a contest needs a note.",
} as const;

function recordDecision(records: ModelRecords, action: Exclude<ReviewAction, { kind: "resolve" }>): DecisionFields {
	const { kind, scopeId, target } = action;
	if (!records.scopes.some(({ id }) => id === scopeId)) throw new Error("Unknown review scope.");
	if (!records[recordCollections[target.kind]].some(({ id }) => id === target.id)) {
		throw new Error("Unknown review target.");
	}
	// Notes are typed by a person; an empty optional note gets a stated placeholder, never invented content.
	const note = action.note?.trim();
	if (!note && (kind === "reject" || kind === "revise")) throw new Error(missingNote[kind]);
	return { scopeId, target: { kind: target.kind, id: target.id }, outcome: kind, rationale: note || "No note given." };
}

function contestDecision(records: ModelRecords, action: Extract<ReviewAction, { kind: "resolve" }>): DecisionFields {
	const contest = records.contests.find(({ id }) => id === action.contestId);
	if (!contest) throw new Error("Unknown contest.");
	if (!summarizeContestReview([contest], records.decisions).openContestIds.length) {
		throw new Error("This contest is already resolved.");
	}
	const note = action.note.trim();
	if (!note) throw new Error(missingNote.resolve);
	const upheld = action.resolution === "uphold";
	return {
		scopeId: contest.scopeId,
		target: { kind: contest.target.kind, id: contest.target.id },
		contestId: contest.id,
		outcome: upheld ? "revise" : "accept",
		rationale: `Contest ${upheld ? "upheld" : "dismissed"}: ${note}`,
	};
}

// Object.keys loses the literal key type of a const object.
const recordKinds = Object.keys(recordCollections) as ModelRecordRef["kind"][];

/** Find the records a command reference names: `<id>`, or `<kind>:<id>` when an ID exists in several collections. */
export function findReviewTargets(records: ModelRecords, reference: string): ModelRecordRef[] {
	const has = (kind: ModelRecordRef["kind"], id: string) =>
		records[recordCollections[kind]].some((record) => record.id === id);
	const split = reference.indexOf(":");
	const prefix = reference.slice(0, split);
	const id = reference.slice(split + 1);
	if (split > 0 && isRecordKind(prefix) && has(prefix, id)) return [{ kind: prefix, id }];
	return recordKinds.filter((kind) => has(kind, reference)).map((kind) => ({ kind, id: reference }));
}

// Command text is user input: check the kind before indexing collections with it.
function isRecordKind(value: string): value is ModelRecordRef["kind"] {
	return Object.hasOwn(recordCollections, value);
}

/** The scope a record belongs to, for reviews recorded outside the inspector; `fallback` covers evidence. */
export function recordOwnerScopeId(records: ModelRecords, target: ModelRecordRef, fallback: string): string {
	const scenarioScope = (scenarioId: string) => records.scenarios.find(({ id }) => id === scenarioId)?.scopeId;
	switch (target.kind) {
		case "scope":
			return target.id;
		case "objective":
			return records.scopes.find(({ objectiveIds }) => objectiveIds.includes(target.id))?.id ?? fallback;
		case "trust-zone":
			return records.trustZones.find(({ id }) => id === target.id)?.scopeId ?? fallback;
		case "data-flow":
			return records.dataFlows.find(({ id }) => id === target.id)?.scopeId ?? fallback;
		case "scenario":
			return scenarioScope(target.id) ?? fallback;
		case "control-observation":
		case "impact-assessment":
		case "mitigation-priority": {
			const record = records[recordCollections[target.kind]].find(({ id }) => id === target.id);
			return (record && scenarioScope(record.scenarioId)) ?? fallback;
		}
		case "evidence":
			return fallback;
	}
}
