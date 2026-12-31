# Azure DevOps

## Connect a project

1. Collect the matching Entra tenant. For Azure role evidence, also collect the Azure subscriptions linked to that tenant.
2. In Settings → Credentials, add an Azure DevOps PAT, a client ID and secret, a managed identity or a workload identity. A worker using workload identity needs its projected token at `AZURE_FEDERATED_TOKEN_FILE`. For system-assigned managed identity leave the client ID blank. The worker requests tokens for the Azure DevOps audience.
3. In Settings → Platforms, add Azure DevOps. Enter the organization name and the exact project names or IDs, one per line. Select the Entra tenant and credential. The organization and linked tenant are fixed after creation.
4. Choose Run now. The task reads metadata and queues linking and risk evaluation. Open Inventory → Azure DevOps to check coverage, then Reports → CI/CD Access for pipeline authorizations, checks, workload identities and Azure grants.

A PAT applies to the organization and inherits the user's permissions. Project selection limits the collector. Rotate expiring tokens by assigning a replacement credential. The collector issues GET requests only. It never requests more scopes. A project may return a successful empty result when the caller can see no resources.

The read scopes for the scanner are `vso.project`, `vso.graph`, `vso.identity`, `vso.build`, `vso.code`, `vso.serviceendpoint`, `vso.agentpools`, `vso.variablegroups_read` and `vso.memberentitlementmanagement`. Environment and checks endpoints can still deny access. The collector reads project-scoped Graph subjects and direct group memberships. It resolves additional subjects only by descriptors returned from those memberships. Agent pools come from the project's queues. Pipeline definitions supply repository and queue references. The collector discards variable values, scripts and connection secrets.

## Evidence and coverage

Each configured source owns one organization and a separate set of objects per project. A refresh reconciles stable object IDs in one transaction. Failure to resolve a selected project aborts publication. A failed dataset keeps unobserved objects as stale, and previous membership, branch policy and authorization evidence is separated from current relationships. Removing a project from a successful selection removes its inventory. Missing checks are unknown. An empty successful check response means no checks were reported for that resource.

Only an exact Entra origin ID and tenant match links an account. The linked Entra account supplies its Persona through `HAS_IDENTITY`. An Azure Resource Manager service connection requires both the tenant ID and a unique matching service principal client ID. The Azure reach provider evaluates the workload's access including group paths, conditional grants and denies. `ADO_AZURE_ACCESS` stores its evidence for rule queries. A workload can hold privileges beyond a connection's configured subscription. These paths describe possible access, without asserting that a run used a credential or passed an approval.

The nine built-in rules cover default branches without blocking policies, collection-wide job scope, client-secret authentication, open service connections, open secret variable groups, open self-hosted pools, open environments and two forms of privileged Azure access. The critical path requires an enabled pipeline, a ready connection, a successful empty checks response and a confirmed Azure control grant. Gated or uncertain privilege paths go to a separate review rule. A pipeline authorization alone never proves execution.

In Settings → Risk Rules, build a path from the `azure_devops` platform and `object` entity. Add `ADO_AUTHORIZED` and `ADO_AZURE_ACCESS` to follow a pipeline to an Azure resource. Choose a capability, use the generated Cypher and test the draft. For example, this query highlights approval-gated paths with role-management access.

```cypher
MATCH (p:ADOPipeline)-[:ADO_AUTHORIZED]->(c:ADOConnection {gate:'Approval'})
      -[g:ADO_AZURE_ACCESS {kind:'CAN_MANAGE_ACCESS'}]->(a:AzureObject)
RETURN p.uid AS entity_id, p.source_platform_id AS source_platform_id,
       {connection:c.display_name, connection_id:c.uid, target:a.uid,
        gate:c.gate, capability:g.capability, role:g.role, scope:g.scope,
        azure_confidence:g.confidence} AS evidence
```

## Verification

Run `pytest -q tests/test_azure_devops.py` in the backend. Set `UNHIRO_TEST_NEO4J` and `UNHIRO_TEST_NEO4J_PASSWORD` only for a disposable graph. In the frontend run `node --test tests/azure-devops.test.mjs` and `npm run build`.
