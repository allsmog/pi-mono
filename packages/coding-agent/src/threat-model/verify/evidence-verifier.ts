import { createHash } from "node:crypto";
import { Check } from "typebox/value";
import type { FlowGraph } from "../../flow/types.ts";
import { type Evidence, EvidenceSchema, type SourceProofPointer } from "../architecture.ts";
import { isWorkspaceSourcePath, readBoundedWorkspaceSource, type SourceReadFailure } from "../security/tool-guard.ts";

const defaultMaxSourceReads = 64;

export interface EvidenceVerificationContext {
	/** Host-selected root; an imported graph's self-reported project.root is not trusted. */
	root: string;
	graph: FlowGraph;
	/** Abort verification without publishing a partial result. */
	signal?: AbortSignal;
	/** Maximum distinct workspace files read during verification. Defaults to 64. */
	maxSourceReads?: number;
}

export type EvidenceIssue =
	| SourceReadFailure
	| "invalid-shape"
	| "duplicate-id"
	| "invalid-range"
	| "hash-mismatch"
	| "source-budget-exhausted"
	| "missing-graph-reference"
	| "unknown-graph-reference"
	| "ambiguous-graph-reference"
	| "missing-basis"
	| "invalid-basis"
	| "cyclic-basis";

type EvidenceStatus =
	| { status: "invalid"; issue: EvidenceIssue }
	| { status: "verified-source"; sha256: string; hash: "matched" | "observed" }
	| { status: "verified-graph" }
	| { status: "attributed" }
	| { status: "inference" };

export type EvidenceVerification = { id?: string } & EvidenceStatus;

type SourceMetadataResult = { ok: true; sha256: string; lineCount: number } | { ok: false; reason: SourceReadFailure };

/** Build a canonical reference to an exact range in a guarded read, not a claim about that range. */
export function createSourceEvidence({ file, line, endLine, sha256 }: SourceProofPointer): Evidence {
	const anchor = { file, line, endLine, sha256 };
	return {
		id: `evidence:read:${createHash("sha256").update(JSON.stringify(anchor)).digest("hex")}`,
		summary: "Bounded source excerpt; the reference is not runtime or claim verification.",
		provenance: { kind: "source", ...anchor },
	};
}

/** Check shape and provenance, not claim truth. Never fetch documentation or return source text. */
export async function verifyEvidence(
	records: readonly unknown[],
	context: EvidenceVerificationContext,
): Promise<EvidenceVerification[]> {
	const { signal } = context;
	const maxSourceReads = context.maxSourceReads ?? defaultMaxSourceReads;
	if (!Number.isSafeInteger(maxSourceReads) || maxSourceReads < 0) {
		throw new RangeError("Invalid source read limit.");
	}
	signal?.throwIfAborted();
	const evidenceById = new Map<string, Evidence>();
	const duplicates = new Set<string>();
	const parsed = records.map((record) => {
		if (!Check(EvidenceSchema, record)) return undefined;
		if (evidenceById.has(record.id)) duplicates.add(record.id);
		evidenceById.set(record.id, record);
		return record;
	});
	const statuses = new Map<string, EvidenceStatus>();
	const sources = new Map<string, SourceMetadataResult>();
	const nodeCounts = countIds(context.graph.nodes);
	const edgeCounts = countIds(context.graph.edges);
	const dependents = new Map<string, string[]>();
	const waiting = new Map<string, number>();
	const settled: string[] = [];

	for (const [id, evidence] of evidenceById) {
		signal?.throwIfAborted();
		const provenance = evidence.provenance;
		let result: EvidenceStatus;
		if (duplicates.has(id)) {
			result = { status: "invalid", issue: "duplicate-id" };
		} else if (provenance.kind === "source") {
			result = await verifySource(provenance, context.root, sources, maxSourceReads, signal);
			signal?.throwIfAborted();
		} else if (provenance.kind === "flow-graph") {
			const references = [
				...provenance.nodeIds.map((node) => nodeCounts.get(node) ?? 0),
				...provenance.edgeIds.map((edge) => edgeCounts.get(edge) ?? 0),
			];
			result =
				references.length === 0
					? { status: "invalid", issue: "missing-graph-reference" }
					: references.includes(0)
						? { status: "invalid", issue: "unknown-graph-reference" }
						: references.some((count) => count !== 1)
							? { status: "invalid", issue: "ambiguous-graph-reference" }
							: { status: "verified-graph" };
		} else if (provenance.kind === "inference") {
			if (provenance.basisEvidenceIds.some((basis) => !evidenceById.has(basis))) {
				result = { status: "invalid", issue: "missing-basis" };
			} else {
				waiting.set(id, provenance.basisEvidenceIds.length);
				for (const basis of provenance.basisEvidenceIds) {
					const existing = dependents.get(basis);
					if (existing) existing.push(id);
					else dependents.set(basis, [id]);
				}
				continue;
			}
		} else {
			result = { status: "attributed" };
		}
		statuses.set(id, result);
		settled.push(id);
	}

	signal?.throwIfAborted();
	// Process each link once without recursion. An invalid basis invalidates downstream inferences.
	for (const basis of settled) {
		for (const id of dependents.get(basis) ?? []) {
			const remaining = waiting.get(id);
			if (remaining === undefined) continue;
			if (statuses.get(basis)?.status === "invalid") {
				statuses.set(id, { status: "invalid", issue: "invalid-basis" });
			} else if (remaining === 1) {
				statuses.set(id, { status: "inference" });
			} else {
				waiting.set(id, remaining - 1);
				continue;
			}
			waiting.delete(id);
			settled.push(id);
		}
	}

	return parsed.map((record) => {
		if (!record) return { status: "invalid", issue: "invalid-shape" };
		// Unsettled evidence participates in or depends on a cycle of inference bases.
		const status = statuses.get(record.id) ?? { status: "invalid", issue: "cyclic-basis" };
		return { id: record.id, ...status };
	});
}

function countIds(records: readonly { id: string }[]): Map<string, number> {
	const counts = new Map<string, number>();
	for (const { id } of records) counts.set(id, (counts.get(id) ?? 0) + 1);
	return counts;
}

async function verifySource(
	provenance: Extract<Evidence["provenance"], { kind: "source" }>,
	root: string,
	sources: Map<string, SourceMetadataResult>,
	maxSourceReads: number,
	signal?: AbortSignal,
): Promise<EvidenceStatus> {
	const { file, line, endLine = line, sha256 } = provenance;
	if (!Number.isSafeInteger(line) || !Number.isSafeInteger(endLine) || line < 1 || endLine < line) {
		return { status: "invalid", issue: "invalid-range" };
	}
	if (!isWorkspaceSourcePath(file)) return { status: "invalid", issue: "path-denied" };
	let source = sources.get(file);
	if (source === undefined) {
		if (sources.size >= maxSourceReads) return { status: "invalid", issue: "source-budget-exhausted" };
		signal?.throwIfAborted();
		const read = await readBoundedWorkspaceSource(root, file);
		signal?.throwIfAborted();
		source = read.ok ? { ok: true, sha256: read.sha256, lineCount: read.lines.length } : read;
		sources.set(file, source);
	}
	if (!source.ok) return { status: "invalid", issue: source.reason };
	if (sha256 !== undefined && source.sha256 !== sha256) return { status: "invalid", issue: "hash-mismatch" };
	if (endLine > source.lineCount) return { status: "invalid", issue: "invalid-range" };
	return { status: "verified-source", sha256: source.sha256, hash: sha256 === undefined ? "observed" : "matched" };
}
