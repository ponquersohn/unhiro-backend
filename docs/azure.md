# Microsoft Azure inventory

Run the normal backend database setup to apply migration 005, register the coverage table and refresh risk policies. Start the API and Celery worker with the same Redis URL and Fernet ENCRYPTION_KEY. HTTP works for local development. Use HTTPS on shared networks to protect Microsoft tokens in transit.

Unhiro does not require an application login. Anyone with direct API access can view inventory and start collection with assigned credentials. Temporary references are scoped to a platform and Microsoft API. Keep the whole app behind a trusted access gateway, including existing platform settings, task management, workbench and risk APIs. Do not log request bodies or authorization headers.

1. In Settings → Platforms, add or select an Entra platform with a tenant GUID. For nested groups, enable full directory and membership sync and run Entra collection first.
2. Add Microsoft Azure, select the linked platform and choose temporary authentication or assign a saved Microsoft credential. Each platform has independent credentials. CLI and federated identity run on the worker. Set AZURE_FEDERATED_TOKEN_FILE there for federation. Certificates use one PEM bundle containing the certificate and private key.
3. In Settings → Platforms, open Connection & collection for the platform. For temporary access, obtain a token on your host using the appropriate command below. Paste only into the masked token field. Never put tokens in task settings, saved credentials, chat, shell arguments or URLs.

```sh
az account get-access-token --resource-type arm --query accessToken -o tsv
az account get-access-token --resource-type ms-graph --query accessToken -o tsv
```

4. Test the connection. ARM discovery is restricted to the linked tenant. Select subscriptions, or enable **Collect all enabled subscriptions** to resolve the tenant's current enabled subscriptions each time a poll starts. Graph testing checks organization read access. Temporary tokens expire after at most one hour in Redis and are consumed when the worker starts collection.
5. Inspect Inventory → Microsoft Azure → Coverage for dataset status and last successful enumeration. For an interrupted ARM scan, submit a fresh token and choose Resume. Graph scans restart from the beginning. A successful response may still be security-trimmed by Azure. Treat counts as visible inventory. Authorization evidence describes permissions independently of network reachability.

The collector uses management-plane requests and Resource Graph queries. It never requests vault contents. The synthetic tests run with `python -m pytest tests/test_azure.py`.

## Interpreting large scans

Coverage tracks each ARM dataset separately. An Available result means enumeration succeeded for the visible objects. The inventory counts distinct Azure IDs, so adding subscription-level observations can count shared assignments more than once. The overview caches totals for up to 20 seconds.

Large datasets are written to Neo4j in bounded transactions. If a dataset write fails, its coverage is Partial and the poll continues with other datasets and subscriptions; the execution details record a sanitized Neo4j error. In all-subscriptions mode, subscriptions that are no longer enabled or visible are marked Unavailable.

Role definitions are stored once per tenant, keyed `/providers/microsoft.authorization/roledefinitions/<guid>`. ARM lists every definition under each subscription's path, but a definition is one tenant object: built-in roles cannot be edited, and a custom role edit applies everywhere (`assignableScopes` in its detail says where it can be used). Each subscription that lists a definition has an `OBSERVED` edge to it, which the subscription filter uses; assignments link with `GRANTS_ROLE`. Graphs collected before this change held one copy per subscription (127k nodes for 1.3k roles). The next Azure poll converges on its own, or run `python -m scripts.dedupe_azure_role_definitions --apply` (dry run without `--apply`).

Authorization also depends on the linked Entra directory. With user or group membership sync disabled, access stays Potential or Unknown even if every ARM request succeeds. Open Access on a child resource to resolve inherited paths. A zero count of confirmed privileged users does not establish that nobody has privileged access.

Access is not stored per person or resource. Each poll records what a role allows on the role itself (`capabilities`, plus `write_types`/`write_except` for roles limited to some resource types), and rules and pages follow the links: identity → `MEMBER_OF` → group → `HAS_AZURE_ASSIGNMENT` → assignment → `GRANTS_ROLE` → role, and assignment → `AT_SCOPE` → scope → `CONTAINS` → resource. Findings are reported where the grant was made. Deny assignments and legacy vault access policies carry the same `capabilities`.

Roles that can be activated through Privileged Identity Management are collected as assignments with `eligible: true`. Eligible assignments and assignments with a condition give Potential access; others give Confirmed access. A tenant without the PIM licence shows the dataset as unavailable and is otherwise unaffected.

The Azure risk evaluation reuses the latest Entra findings and updates affected entities and personas. Azure rules with explicit rule dependencies trigger a full evaluation. Assignments, access policies and managed identities are connected to Entra accounts by the link run that follows every collection of either side (`link_principals`).
