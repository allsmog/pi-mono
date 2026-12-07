import type { BusinessObjective, DataFlow, Scope, TrustZone } from "../architecture.ts";
import type { ModelRecords, ThreatModelWorkspace } from "../workspace.ts";

export interface ScopeContext {
	scope: Scope;
	/** Root first, current scope last. */
	breadcrumbs: Scope[];
	children: Scope[];
	objectives: BusinessObjective[];
	trustZones: TrustZone[];
	dataFlows: DataFlow[];
	boundaryFlows: DataFlow[];
}

/** Return the root-to-scope path; orphaned and cyclic chains are not navigable. */
export function getScopePath(records: Pick<ModelRecords, "scopes">, rootScopeId: string, scopeId: string): Scope[] {
	const scopes = new Map(records.scopes.map((scope) => [scope.id, scope]));
	const seen = new Set<string>();
	const path: Scope[] = [];
	let next: string | undefined = scopeId;
	while (next !== undefined) {
		const scope = scopes.get(next);
		if (!scope || seen.has(next)) throw new Error("Invalid scope hierarchy.");
		path.push(scope);
		if (next === rootScopeId && scope.parentId === undefined) return path.reverse();
		seen.add(next);
		next = scope.parentId;
	}
	throw new Error("Scope is not in the workspace hierarchy.");
}

/** Drill into a scope while retaining ancestor objectives and applicable trust-boundary context. */
export function getScopeContext(workspace: ThreatModelWorkspace, scopeId: string): ScopeContext {
	const { rootScopeId, records } = workspace;
	const breadcrumbs = getScopePath(records, rootScopeId, scopeId);
	const scope = breadcrumbs[breadcrumbs.length - 1];
	const pathIds = new Set(breadcrumbs.map(({ id }) => id));
	const objectives = new Set(breadcrumbs.flatMap(({ objectiveIds }) => objectiveIds));
	const currentNodes = new Set(scope.flowNodeIds);
	const localZones = new Set(records.trustZones.filter((zone) => zone.scopeId === scopeId).map(({ id }) => id));
	const nearbyEdges = new Set(
		workspace.flowGraph.edges
			.filter(({ source, target }) => currentNodes.has(source) || currentNodes.has(target))
			.map(({ id }) => id),
	);
	const localScenarios = records.scenarios.filter((scenario) => scenario.scopeId === scopeId);
	const linkedFlows = new Set(localScenarios.flatMap(({ dataFlowIds }) => dataFlowIds));
	const linkedZones = new Set(localScenarios.flatMap(({ trustZoneIds }) => trustZoneIds));
	const dataFlows = records.dataFlows.filter(
		(flow) =>
			pathIds.has(flow.scopeId) ||
			localZones.has(flow.sourceZoneId) ||
			localZones.has(flow.targetZoneId) ||
			linkedFlows.has(flow.id) ||
			flow.flowEdgeIds.some((id) => nearbyEdges.has(id)),
	);
	const endpointIds = new Set(dataFlows.flatMap((flow) => [flow.sourceZoneId, flow.targetZoneId]));
	return structuredClone({
		scope,
		breadcrumbs,
		children: records.scopes.filter(({ parentId }) => parentId === scopeId),
		objectives: records.objectives.filter(({ id }) => objectives.has(id)),
		trustZones: records.trustZones.filter(
			(zone) =>
				pathIds.has(zone.scopeId) ||
				endpointIds.has(zone.id) ||
				linkedZones.has(zone.id) ||
				zone.flowNodeIds.some((id) => currentNodes.has(id)),
		),
		dataFlows,
		boundaryFlows: dataFlows.filter(({ sourceZoneId, targetZoneId }) => sourceZoneId !== targetZoneId),
	});
}
