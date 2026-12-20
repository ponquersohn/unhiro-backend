# Database setup in Kubernetes

Run `unhiro-setup-db` once from the **same backend image version** that will
serve API requests. It creates the audit table, applies SQL migrations, creates
remaining SQLAlchemy tables, and refreshes built-in rules and example queries.
The command exits with an error on table creation or seed refresh failure.
The existing SQL migration runner still suppresses individual statement errors;
check its logs during deployment. Its migration behavior needs separate
hardening before relying on it as a complete schema validation gate.

The sample Job is `deploy/db-setup-job.yaml`. It uses the `nonprod` image tag.
Set its image to the exact version or digest used by the API and worker before
deploying to another environment. Create the `unhiro-backend-db` Secret in the
same namespace with `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`,
`POSTGRES_PASSWORD`, and `POSTGRES_DB` (or adapt `envFrom` to your existing
Secret). Never put the values in the manifest.

For each deployment, create a fresh Job and wait for it to complete before
updating the API and worker Deployments:

```sh
kubectl create -f deploy/db-setup-job.yaml
kubectl wait --for=condition=complete job/<created-job-name> --timeout=300s
```

Use the Job name returned by `kubectl create` in the wait command. Check its
logs if it fails. Do not run this as an init container on every API replica:
replicas can start concurrently and race while applying schema changes.

## After an upgrade

`GET /risk/export` answers 409 until the first risk evaluation of the new version has
finished. Run **Link platforms** under Settings → Tasks, which also starts an evaluation,
or wait for the next pull.

## Going back to an earlier version

Earlier versions cannot list tasks they do not know: the Tasks page fails. v0.0.4 and
older do not know **Link platforms**. After going back, remove it; the next upgrade
creates it again:

```sql
DELETE FROM tasks WHERE task_definition_name = 'app.integrations.system.tasks.LinkTask';
```
