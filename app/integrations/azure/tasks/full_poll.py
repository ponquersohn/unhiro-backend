import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import httpx
from neo4j.exceptions import Neo4jError

from app.db.neo4j import get_neo4j
from app.db.postgres import SessionLocal
from app.integrations.base import PlatformTask
from app.models.db import Coverage, Platform, TaskExecution
from app.services.microsoft import assigned, linked_tenant, provider
from app.workers.base_task import BaseTask

from .. import temporary
from ..neo4j_batch_service import correlate, publish
from ..services.arm_collector import DATASETS, Arm, Expired, Incomplete


class AzurePollValidationError(ValueError):
    """An operator-facing Azure poll configuration error."""


class FullAzurePollTask(PlatformTask):
    name = "app.integrations.azure.tasks.full_poll.FullAzurePollTask"
    label = "Azure inventory and access"
    description = "Read selected subscriptions and resolve Azure access"
    estimated_duration_seconds = 3600
    renderer_key = "azure_full_scan_status"
    requires_credential = False
    evaluation_scope = "azure"
    before_start = BaseTask.before_start

    def on_success(self, retval, task_id, args, kwargs):
        if retval.get("probe"):
            BaseTask.on_success(self, retval, task_id, args, kwargs)
        else:
            super().on_success(retval, task_id, args, kwargs)

    def scope_after(self, retval):
        return self.evaluation_scope if retval.get("evaluate") else None

    def run(
        self,
        platform_id,
        reference=None,
        owner=None,
        probe=False,
        resume=None,
        **kwargs,
    ):
        with SessionLocal() as db:
            platform = db.get(Platform, platform_id)
            if (
                not platform
                or not platform.enabled
                or platform.platform_type != "azure"
            ):
                raise ValueError("Invalid Azure platform")
            cfg = platform.config
            if linked_tenant(db, cfg["linked_platform_id"]) != cfg["tenant_id"]:
                raise ValueError("Linked tenant changed")
            if reference:
                credential = temporary.read(reference, owner, not probe)
            else:
                credential = provider(assigned(db, platform_id, self.name))
            redis = temporary.cache()
            job_id = self.request.id  # Celery request state is thread-local.

            def check():
                if redis.exists("cancel:" + job_id):
                    raise RuntimeError("Collection cancelled")

            arm = Arm(credential, check)
            lock = redis.lock(
                f"azure-poll:{platform_id}", timeout=14400, blocking=False
            )
            try:
                if not lock.acquire():
                    raise AzurePollValidationError("An Azure poll is already running")
                return self.scan(db, platform_id, cfg, arm, probe, resume)
            except Expired:
                raise ValueError("Submit a replacement Microsoft token") from None
            except Exception as exc:  # noqa: BLE001 - never emit SDK error bodies in task results
                db.rollback()
                if lock.owned() and not probe:
                    db.query(Coverage).filter_by(
                        platform_id=platform_id, state="Running"
                    ).update({"state": "Partial"})
                    db.commit()
                if isinstance(exc, AzurePollValidationError):
                    raise
                raise RuntimeError(
                    "Azure collection interrupted. Check credentials, selection and coverage."
                ) from None
            finally:
                arm.http.close()
                if lock.owned():
                    lock.release()

    def scan(self, db, p, cfg, arm, probe, resume):
        graph = get_neo4j()
        tenant = cfg["tenant_id"]
        scan = resume or str(uuid.uuid4())
        selected = cfg["subscriptions"]
        all_subscriptions = cfg.get("all_subscriptions", False)
        self.update_progress(
            self.request.id, "discovery", 2, "Checking subscriptions and tenant"
        )
        if not probe:
            if not selected and not all_subscriptions:
                raise AzurePollValidationError("Select subscriptions")
            graph.execute_write(
                """MATCH (n:AzureObject {source_platform_id:$p})
                CALL { WITH n SET n.coverage='Stale',n.authorization_complete=false }
                IN TRANSACTIONS OF 500 ROWS""",
                {"p": p},
            )
        found = {
            s["subscriptionId"].lower(): s
            for s in arm.pages("/subscriptions?api-version=2022-12-01")
            if s.get("tenantId", "").lower() == tenant.lower()
        }
        if not found:
            if not probe:
                db.query(Coverage).filter_by(platform_id=p).update(
                    {"state": "Unavailable", "scan": scan}
                )
                db.commit()
            raise AzurePollValidationError("No matching subscriptions")
        if all_subscriptions:
            selected = [
                sub for sub, item in found.items()
                if item.get("state", "").lower() == "enabled"
            ]
            if not probe:
                db.query(Coverage).filter(
                    Coverage.platform_id == p,
                    Coverage.subscription != "tenant",
                    ~Coverage.subscription.in_(selected),
                ).update({"state": "Unavailable", "scan": scan}, synchronize_session=False)
                db.commit()
                graph.execute_write(
                    """MATCH (n:AzureObject {source_platform_id:$p})
                    WHERE n.subscription IS NOT NULL AND n.subscription <> 'tenant'
                    AND NOT n.subscription IN $selected
                    CALL { WITH n SET n.coverage='Unavailable',n.authorization_complete=false }
                    IN TRANSACTIONS OF 500 ROWS""",
                    {"p": p, "selected": selected},
                )
            if not selected:
                raise AzurePollValidationError("No enabled subscriptions")
        report = {}
        # Seconds per dataset spent waiting on ARM (beyond the prefetch
        # overlap) vs writing Neo4j, so the next bottleneck is visible from
        # the execution record.
        timing = {}
        dataset_errors = {}

        def save_timing():
            current = getattr(self, "execution", None)
            execution = current and db.get(TaskExecution, current.id)
            if not isinstance(execution, TaskExecution):
                return
            # Progress updates write details from their own session.
            db.refresh(execution)
            execution.details = {
                **(execution.details or {}),
                "dataset_seconds": {
                    k: {n: round(v, 1) for n, v in t.items()} for k, t in timing.items()
                },
                "dataset_errors": dataset_errors,
            }
            db.commit()

        def stage(sub, dataset, fetch):
            key = (p, sub, dataset)
            row = db.get(Coverage, key)
            if not probe:
                if row and row.scan == scan and row.state == "Available":
                    return row.state
                if not row:
                    row = Coverage(platform_id=p, subscription=sub, dataset=dataset)
                    db.add(row)
                row.scan = scan
                row.state = "Running"
                db.commit()
            spent = timing.setdefault(dataset, {"fetch_wait": 0.0, "write": 0.0})
            try:
                started = time.monotonic()
                items = fetch()
                arm.check()
                spent["fetch_wait"] += time.monotonic() - started
                if not probe:
                    started = time.monotonic()
                    row.item_count = publish(graph, p, sub, dataset, scan, items)
                    spent["write"] += time.monotonic() - started
                    row.last_success = datetime.now(UTC)
                state = "Available"
            except Expired:
                if not probe:
                    row.state = "Expired"
                    db.commit()
                raise
            except httpx.HTTPStatusError as exc:
                state = "Unavailable" if exc.response.status_code == 403 else "Partial"
            except Neo4jError as exc:
                state = "Partial"
                message = str(exc).lower()
                dataset_errors.setdefault(sub, {})[dataset] = (
                    "Neo4j transaction memory limit exceeded"
                    if "dbms.memory.transaction.total.max" in message
                    or "transaction memory limit" in message
                    or "memorypooloutofmemoryerror" in getattr(exc, "code", "").lower()
                    else "Neo4j write failed"
                )
            except (httpx.HTTPError, Incomplete, KeyError, ValueError, TypeError):
                state = "Partial"
            if not probe:
                row.state = state
                db.commit()
            return state

        hierarchy = "Disabled"
        if cfg["management_groups"]:
            hierarchy = stage(
                "tenant", "management-groups", lambda: arm.hierarchy(selected, probe)
            )
        targets = selected if all_subscriptions or not probe else list(found)
        # Overlap slow ARM pages with Neo4j writes without queuing a whole tenant.
        flags = {
            "resources": "resources",
            "resource-groups": "resources",
            "key-vaults": "key_vaults",
        }

        def prefetch():
            with ThreadPoolExecutor(max_workers=8) as pool:
                window = {}
                try:
                    for index, target in enumerate(targets):
                        for sub_id in targets[index : index + 3]:
                            if sub_id in window or sub_id not in found:
                                continue
                            jobs = {}
                            window[sub_id] = jobs
                            for name in DATASETS:
                                if not cfg[flags.get(name, "rbac")]:
                                    continue
                                previous = (
                                    db.get(Coverage, (p, sub_id, name))
                                    if resume and not probe
                                    else None
                                )
                                if (
                                    previous
                                    and previous.scan == scan
                                    and previous.state == "Available"
                                ):
                                    continue
                                jobs[name] = pool.submit(
                                    arm.collect, sub_id, name, probe
                                )
                        yield index, target, window.pop(target, {})
                finally:
                    for jobs in window.values():
                        for future in jobs.values():
                            future.cancel()

        for i, sub, pending in prefetch():
            states = {}
            report[sub] = {
                "name": found.get(sub, {}).get("displayName", sub),
                "datasets": states,
            }
            if sub not in found:
                states["subscriptions"] = "Unavailable"
                if not probe:
                    db.query(Coverage).filter_by(
                        platform_id=p, subscription=sub
                    ).update({"state": "Unavailable", "scan": scan})
                    db.commit()
                continue
            states["subscriptions"] = stage(
                sub, "subscriptions", lambda sub=sub: [found[sub]]
            )
            for j, dataset in enumerate(DATASETS):
                if not cfg[flags.get(dataset, "rbac")]:
                    states[dataset] = "Disabled"
                    if not probe:
                        db.query(Coverage).filter_by(
                            platform_id=p, subscription=sub, dataset=dataset
                        ).update({"state": "Disabled", "scan": scan})
                        db.commit()
                elif dataset not in pending:
                    states[dataset] = "Available"
                else:
                    self.update_progress(
                        self.request.id,
                        dataset,
                        5 + 85 * (i + j / len(DATASETS)) / len(targets),
                        f"{i + 1}/{len(targets)} · {dataset}",
                    )
                    states[dataset] = stage(sub, dataset, pending[dataset].result)
            if not probe:
                linked = db.get(Platform, cfg["linked_platform_id"])
                membership = graph.execute_query(
                    """MATCH (d:DirectoryCoverage {source_platform_id:$linked})
                       RETURN d.memberships AS state""", {"linked":cfg["linked_platform_id"]})
                directory = (
                    cfg["groups"]
                    and linked.config.get("sync_users_and_groups", False)
                    and linked.config.get("sync_group_memberships", True)
                    and membership == [{"state":"Complete"}]
                )
                coverage = (
                    "Complete"
                    # PIM needs a licence some tenants lack; without it only
                    # potential access is unknown.
                    if all(
                        v == "Available"
                        for k, v in states.items()
                        if k != "role-eligibilities"
                    )
                    and hierarchy == "Available"
                    and directory
                    else "Partial"
                )
                auth = (
                    all(
                        states[k] == "Available"
                        for k in ("role-assignments", "role-definitions", "denies")
                    )
                    and directory
                )
                graph.execute_write(
                    """MATCH (n:AzureObject {source_platform_id:$p,subscription:$sub})
                CALL { WITH n
                    SET n.coverage=$coverage,n.authorization_complete=$auth AND (NOT n:AzureKeyVault OR $vault),
                    n.vault_current=$vault }
                IN TRANSACTIONS OF 500 ROWS""",
                    {
                        "p": p,
                        "sub": sub,
                        "coverage": coverage,
                        "auth": auth,
                        "vault": states["key-vaults"] == "Available",
                    },
                )
                save_timing()
        if not probe:
            # Management groups and role definitions are shared by the tenant, so
            # no subscription stamps them: those seen in this scan are current.
            graph.execute_write(
                """MATCH (n:AzureObject {source_platform_id:$p})
                WHERE n.coverage='Stale' AND (n.management_groups_scan=$scan OR n.role_definitions_scan=$scan)
                SET n.coverage='Complete'""",
                {"p": p, "scan": scan},
            )
            self.update_progress(
                self.request.id, "correlation", 92, "Connecting resources and assignments"
            )
            correlate(graph, p)
            from ..services.role_grants import classify

            self.update_progress(
                self.request.id, "role-capabilities", 96, "Resolving what each role allows"
            )
            classify(graph, p)
        self.update_progress(
            self.request.id, "complete", 100, "Azure collection complete"
        )
        return {
            "tenant": tenant,
            "subscriptions": report,
            "discovered": len(found),
            "hierarchy": hierarchy,
            "dataset_errors": dataset_errors,
            "scan": scan,
            "probe": probe,
            "evaluate": not probe and cfg["automatic_risk"],
        }
