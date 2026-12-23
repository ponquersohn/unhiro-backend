"""
Celery task: Full EntraID scan.

Three-phase pipeline:
  Phase 1 — Download all data from Microsoft Graph in parallel
  Phase 2 — Build in-memory lookup and consent maps
  Phase 3 — Batch-persist everything to Neo4j
"""

import asyncio
import logging
import uuid
from time import monotonic
from typing import Any, Dict, List, Optional, Sequence, Set

from app.db.neo4j import get_neo4j
from app.db.postgres import SessionLocal
from app.integrations.base import PlatformTask
from app.workers.base_task import BaseTask
from app.workers.task_log import log_event
from app.integrations.entraid.neo4j_batch_service import Neo4jBatchService
from app.integrations.entraid.person import person_key
from app.integrations.entraid.processor import EntraIdProcessor
from app.integrations.entraid.services.entra_collector import MS_GRAPH_APP_ID, EntraIDCollector
from app.services.neo4j_service import Neo4jService

logger = logging.getLogger(__name__)


async def _offload(write, *args, **kwargs):
    """Run a batch-service write (blocking Neo4j calls behind `async def`) in a thread.

    Keeps the event loop free so prefetched Graph pages and in-flight $batch
    reads progress while Neo4j writes.
    """
    return await asyncio.to_thread(lambda: asyncio.run(write(*args, **kwargs)))


class FullEntraPollTask(PlatformTask):
    """Full scan of apps, permissions, credentials, users, and groups."""

    name = "app.integrations.entraid.tasks.full_poll.FullEntraPollTask"
    label = "Full EntraId data poll"
    description = "Complete poll of applications, permissions, credentials, users and other EntraID entities."
    # Owner-only scan is ~1600s; a full directory sync (users+groups+memberships)
    # at tenant scale can run far longer, hence the generous ceiling.
    estimated_duration_seconds = 7200
    renderer_key = "azure_full_scan_status"
    requires_credential = True

    def before_start(self, task_id, args, kwargs):
        """Credentials are resolved inside run(), so skip PlatformTask's
        credential-loading stub — but still run BaseTask.before_start so the
        TaskExecution record is linked to this celery_task_id and marked
        STARTED. Without this, on_success can't find the record and the
        execution is stuck in QUEUED forever."""
        BaseTask.before_start(self, task_id, args, kwargs)

    def on_success(self, retval, task_id, args, kwargs):
        if kwargs.get("probe"):
            return BaseTask.on_success(self, retval, task_id, args, kwargs)
        return super().on_success(retval, task_id, args, kwargs)

    def run(self, platform_id: int, *args, **kwargs) -> Dict[str, Any]:
        task_id = self.request.id
        db = SessionLocal()
        try:
            logger.info(f"[Task {task_id}] Starting EntraID full scan for platform {platform_id}")
            self.update_progress(task_id, "starting", 0, "Initializing EntraID scan")

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                return loop.run_until_complete(self._execute_scan(task_id, platform_id, db, **kwargs))
            finally:
                connector, self._connector = getattr(self, "_connector", None), None
                if connector is not None:
                    loop.run_until_complete(connector.aclose())
                loop.close()
        except Exception as e:
            if kwargs.get("reference"):
                raise RuntimeError("Graph collection failed. Verify tenant and replace token.") from None
            logger.error(f"[Task {task_id}] Full scan failed: {e}", exc_info=True)
            raise
        finally:
            db.close()

    async def _execute_scan(
        self, task_id: str, platform_id: int, db, reference=None, owner=None, probe=False, **kwargs
    ) -> Dict[str, Any]:
        from app.models.db import Platform

        # ── Load platform ──────────────────────────────────────────────
        platform = db.query(Platform).filter(Platform.id == platform_id).first()
        if not platform:
            raise Exception(f"Platform {platform_id} not found")
        if not platform.enabled:
            raise Exception(f"Platform '{platform.name}' is disabled")

        logger.info(f"[Task {task_id}] Platform: {platform.display_name}")
        self.update_progress(task_id, "loading", 5, "Loading platform and credentials")

        from app.services.microsoft import assigned, provider

        cfg = platform.config or {}
        from app.services.microsoft import linked_tenant

        credentials = {}
        if reference:
            from app.integrations.azure import temporary
            from app.integrations.entraid.services.entra_collector import StaticTokenCredential

            credential = StaticTokenCredential(temporary.read(reference, owner, not probe))
            tenant_id = linked_tenant(db, platform_id)
        else:
            credentials = assigned(db, platform_id, self.name)
            credential = provider(credentials)
            tenant_id = credentials["tenant_id"]
        if reference or probe or credentials.get("kind") == "msi":
            import httpx

            token = credential.get_token("https://graph.microsoft.com/.default").token
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    "https://graph.microsoft.com/v1.0/organization?$select=id",
                    headers={"Authorization": "Bearer " + token},
                )
                response.raise_for_status()
                actual = response.json()["value"][0]["id"].lower()
                if tenant_id and tenant_id.lower() != actual:
                    raise ValueError("Graph tenant mismatch")
                tenant_id = actual
            if probe:
                return {"tenant": tenant_id}

        sync_directory = cfg.get("sync_users_and_groups", False)
        sync_memberships = cfg.get("sync_group_memberships", True)
        platform_context = {
            "platform_id": platform.id,
            "platform_name": platform.display_name,
            "platform_type": platform.platform_type,
            "tenant_id": tenant_id,
        }

        from app.integrations.entraid.services.attributes import plan_for

        attributes = plan_for(cfg)
        connector = self._connector = EntraIDCollector(credential=credential, attributes=attributes)

        neo4j_service = Neo4jService(get_neo4j())
        batch_service = Neo4jBatchService(neo4j_service.conn)
        scan_id = str(uuid.uuid4())
        logger.info(f"[Task {task_id}] Scan ID: {scan_id}")

        # ── Phase 1: Parallel collection ──────────────────────────────────
        self.update_progress(task_id, "downloading", 10, "Downloading data from Microsoft Graph")

        if attributes:
            await attributes.prepare(connector.graph)
        resources = await connector.collect_all_resources_parallel()
        full_sps = resources["full_service_principals"]

        # resources["applications"]: List[Dict] — camelCase, from _serialize_application
        # resources["service_principals"]: Dict[app_id → {object_id, type}] — for consent/linking
        # resources["oauth2_consents"]: Dict[sp_object_id → set[perm_name]] — AllPrincipals only
        # resources["app_role_assignments"]: Dict[principal_id → list[assignment]] — MS Graph only
        # full_sps: Dict[object_id → camelCase SP dict] — for creating SP nodes

        applications: List[Dict] = resources["applications"]
        sp_lookup: Dict[str, Dict] = resources["service_principals"]  # app_id → {object_id, type}
        oauth2_consents: Dict[str, Set[str]] = resources["oauth2_consents"]
        app_role_assignments: Dict[str, List[Dict]] = resources["app_role_assignments"]

        log_event(
            logger,
            f"Downloaded {len(applications)} app registrations, "
            f"{len(full_sps)} service principals, "
            f"{sum(len(v) for v in oauth2_consents.values())} delegated permissions, "
            f"{sum(len(v) for v in app_role_assignments.values())} application permissions"
        )

        # Phase 1b: collect owners in parallel
        self.update_progress(task_id, "downloading_owners", 18, "Collecting application owners")

        owners_by_object_id = await self._collect_owners_parallel(task_id, connector, applications)
        log_event(logger, f"Read the owners of {len(owners_by_object_id)} app registrations")
        self.update_progress(task_id, "downloaded", 25, "All data downloaded")

        # ── Phase 2: Build consent maps ───────────────────────────────────
        self.update_progress(task_id, "combining", 30, "Building consent maps")

        ms_graph_sp_id = "00000003-0000-0000-c000-000000000000"

        # OAuth2 delegated consent: (client_sp_id, resource_sp_id, perm_name) → True
        oauth2_admin_consent_map: Dict = {}
        for grant in resources['delegated_grants']:
            resource = full_sps.get(grant['resource_id']) or {}
            resource_app_id = resource.get('app_id') or resource.get('appId')
            if grant['consent_type'] == 'AllPrincipals' and resource_app_id:
                for perm_name in grant['scopes']:
                    oauth2_admin_consent_map[(grant['client_id'], resource_app_id, perm_name)] = True

        # App role assignment: (principal_sp_id, app_role_id) → True
        app_role_assignment_map: Dict = {}
        for principal_id, assignments in app_role_assignments.items():
            for a in assignments:
                role_id = a.get("app_role_id")
                if role_id:
                    app_role_assignment_map[(principal_id, role_id)] = True

        logger.info(
            f"[Task {task_id}] Consent maps: "
            f"{len(oauth2_admin_consent_map)} delegated, {len(app_role_assignment_map)} application"
        )
        self.update_progress(task_id, "transformed", 40, "Data transformation complete")

        # ── Phase 3: Persist to Neo4j ─────────────────────────────────────
        self.update_progress(task_id, "persisting", 50, "Persisting data to Neo4j")

        # 3.0 Tenant scope boundary
        from app.integrations.entraid.models.graph.nodes import application_registration_props

        await batch_service.create_tenant_node(platform_context)
        writes_started = batch_service.graph_time()

        # 3.1 Service principal nodes (:Identity)
        sp_list = list(full_sps.values())
        sp_count = await batch_service.create_service_principal_nodes_batch(sp_list, platform_context)
        log_event(logger, f"Wrote {sp_count} service principals")
        self.update_progress(task_id, "persisting_sps", 58, "SP nodes written")

        # 3.2 App registrations (the definitions), workload Persona anchors, and the
        # spine. The Persona is thin (id/kind only); AppRegistration is its own node.
        # Workload anchors cover both registered apps and SP-only workloads (gallery
        # apps, managed identities, multi-tenant SaaS not registered here).
        app_registrations: List[Dict] = []
        application_app_ids: List[str] = []
        workload_app_ids: Set[str] = set()
        sp_identity_pairs: List[Dict] = []

        for app in applications:
            app_id = app.get("app_id")
            if not app_id:
                continue
            rec = application_registration_props(app)
            rec["home_tenant_id"] = platform_context.get("tenant_id")
            rec["extra"] = app.get("extra")
            if rec.get("application_object_id"):
                app_registrations.append(rec)
                application_app_ids.append(app_id)
            workload_app_ids.add(app_id)

        for sp in full_sps.values():
            sp_app_id = sp.get("app_id")
            sp_obj_id = sp.get("id")
            if not sp_app_id or not sp_obj_id:
                continue
            workload_app_ids.add(sp_app_id)
            sp_identity_pairs.append({"object_id": sp_obj_id, "app_id": sp_app_id})

        app_reg_count = await batch_service.create_app_registration_nodes_batch(
            app_registrations, platform_context
        )
        workload_count = await batch_service.create_workload_persona_nodes_batch(list(workload_app_ids))
        workload_identity_count = await batch_service.create_workload_identity_relationships_batch(
            sp_identity_pairs, platform_context
        )
        has_reg_count = await batch_service.create_has_registration_relationships_batch(
            application_app_ids, platform_context
        )
        realizes_count = await batch_service.create_realizes_relationships_batch(
            application_app_ids, platform_context
        )
        log_event(logger, f"Wrote {app_reg_count} app registrations and {workload_count} workload identities")

        # 3.4 Permission catalog + requested (on AppReg) vs granted (on SP) edges
        self.update_progress(task_id, "processing_permissions", 62, "Processing permissions")

        processor = EntraIdProcessor(
            neo4j_service=neo4j_service,
            collector=connector,
            db_session=db,
            platform_context=platform_context,
        )
        processor._oauth2_admin_consent_map = oauth2_admin_consent_map
        processor._app_role_assignment_map = app_role_assignment_map

        unique_permissions: Dict = {}  # (api_app_id, permission_id, perm_type) → dict
        requests_edges: List[Dict] = []   # AppReg -> catalog (declared)
        granted_edges: List[Dict] = []     # SP -> catalog (realized)
        defined_edges: List[Dict] = []     # catalog -> resource SP

        for app in applications:
            app_id = app.get("app_id")

            for resource in app.get("required_resource_access", []):
                resource_app_id = resource.get("resource_app_id")

                for access in resource.get("resource_access", []):
                    permission_id = str(access.get("id", ""))
                    permission_type_raw = access.get("type")

                    try:
                        resolved = await processor._resolve_permission(
                            resource_app_id, permission_id, permission_type_raw
                        )
                        permission_id = resolved.permission_id
                        permission_name = resolved.permission_name
                        permission_type = resolved.permission_type
                        description = resolved.description
                        admin_consent_required = resolved.admin_consent_required
                        api_name = resolved.api_name
                        api_app_id = resolved.api_app_id
                    except Exception as e:
                        logger.warning(
                            f"[Task {task_id}] Cannot resolve permission {permission_id}: {e}",
                            extra={"security_event": f"Could not resolve permission {permission_id}: {type(e).__name__}"},
                        )
                        permission_name = f"Unknown:{permission_id[:8]}"
                        permission_type = "Application" if permission_type_raw == "Role" else "Delegated"
                        description = f"Permission {permission_id}"
                        admin_consent_required = True
                        api_name = f"API:{str(resource_app_id)[:8]}"
                        api_app_id = resource_app_id
                    admin_consent_granted = processor.check_admin_consent(
                        app_id=app_id,
                        permission_id=permission_id,
                        permission_name=permission_name,
                        permission_type=permission_type,
                        service_principals=sp_lookup,
                        resource_app_id=resource_app_id,
                    )

                    perm_type = "application" if permission_type == "Application" else "delegated"

                    perm_key = (api_app_id, permission_id, permission_type)
                    if perm_key not in unique_permissions:
                        unique_permissions[perm_key] = {
                            "api_name": api_name,
                            "permission_name": permission_name,
                            "permission_type": permission_type,
                            "permission_id": permission_id,
                            "api_app_id": api_app_id,
                            "description": description,
                            "admin_consent_required": admin_consent_required,
                        }

                    # Declared on the AppRegistration
                    requests_edges.append({
                        "app_id": app_id,
                        "permission_id": permission_id,
                        "perm_type": perm_type,
                        "consent_granted": admin_consent_granted,
                    })
                    defined_edges.append({
                        "permission_id": permission_id,
                        "resource_app_id": api_app_id,
                        "perm_type": perm_type,
                    })

        # Granted application permissions come from the assignments themselves, not
        # from what a registration requests: a managed identity has no registration,
        # and an assignment stays in force after its request is removed.
        for principal_id, assignments in app_role_assignments.items():
            for assignment in assignments:
                role_id = assignment.get("app_role_id")
                if not role_id or principal_id not in full_sps:
                    continue
                resolved = await processor._resolve_permission(MS_GRAPH_APP_ID, role_id, "Role")
                unique_permissions.setdefault((resolved.api_app_id, resolved.permission_id, resolved.permission_type), {
                    "api_name": resolved.api_name,
                    "permission_name": resolved.permission_name,
                    "permission_type": resolved.permission_type,
                    "permission_id": resolved.permission_id,
                    "api_app_id": resolved.api_app_id,
                    "description": resolved.description,
                    "admin_consent_required": resolved.admin_consent_required,
                })
                defined_edges.append({
                    "permission_id": resolved.permission_id,
                    "resource_app_id": resolved.api_app_id,
                    "perm_type": "application",
                })
                granted_edges.append({
                    "sp_object_id": principal_id,
                    "permission_id": resolved.permission_id,
                    "perm_type": "application",
                })

        perm_count = await batch_service.create_permission_nodes_batch(list(unique_permissions.values()))
        requests_count = await batch_service.create_requests_permission_relationships_batch(
            requests_edges, platform_context
        )
        granted_count = await batch_service.create_granted_permission_relationships_batch(
            granted_edges, platform_context
        )
        defined_count = await batch_service.create_defined_by_relationships_batch(
            defined_edges, platform_context
        )
        log_event(
            logger, f"Wrote {perm_count} permissions: {requests_count} requested and {granted_count} granted"
        )
        self.update_progress(task_id, "permissions_complete", 80, "Permissions written")

        # 3.5 Credentials (certificates + secrets) anchored on the AppRegistration
        self.update_progress(task_id, "processing_credentials", 80, "Processing credentials")

        certificates = []
        cert_edges = []
        secrets = []
        secret_edges = []

        for app in applications:
            app_id = app.get("app_id")

            for cert in app.get("key_credentials", []):
                key_id = str(cert.get("key_id", "") or "")
                if key_id:
                    certificates.append(cert)
                    cert_edges.append({"app_id": app_id, "key_id": key_id})

            for secret in app.get("password_credentials", []):
                key_id = str(secret.get("key_id", "") or "")
                if key_id:
                    secrets.append(secret)
                    secret_edges.append({"app_id": app_id, "key_id": key_id})

        cert_count = await batch_service.create_certificate_nodes_batch(certificates, platform_context)
        secret_count = await batch_service.create_secret_nodes_batch(secrets, platform_context)
        cred_rel_count = await batch_service.create_credential_relationships_batch(
            cert_edges, secret_edges, platform_context
        )
        log_event(logger, f"Wrote {cert_count} certificates and {secret_count} client secrets")
        self.update_progress(task_id, "credentials_complete", 84, "Credentials written")

        # Both collections arrive whole or the poll fails, so anything this poll did
        # not write no longer exists in Entra.
        app_sweep = {}
        if applications and full_sps:
            app_sweep = await asyncio.to_thread(
                batch_service.sweep_stale_applications, writes_started, platform_context)
            # Revoked permissions, dropped requests and removed secrets of apps that remain.
            app_sweep["removed_links"] = await asyncio.to_thread(
                batch_service.sweep_stale_links, writes_started, platform_context)
            app_sweep["unused_permissions"] = await asyncio.to_thread(
                batch_service.sweep_unused_permissions, writes_started)

        # 3.6 Owners: users + groups + person Personas + HAS_IDENTITY + OWNED_BY
        self.update_progress(task_id, "processing_owners", 84, "Processing owners")

        seen_user_ids: Set[str] = set()
        seen_group_ids: Set[str] = set()
        unique_users: List[Dict] = []
        unique_groups: List[Dict] = []
        snapshots = []

        for app in applications:
            app_id = app.get("app_id")
            obj_id = app.get("id")
            owners = owners_by_object_id.get(obj_id)
            snapshots.append({"app_id": app_id, "object_id": obj_id,
                              "ids": None if owners is None else list({o["id"] for o in owners})})
            if owners is None:
                continue

            for owner in owners:
                owner_type = owner.get("@odata.type", "")
                owner_id = owner.get("id")
                if not owner_id:
                    continue

                if owner_type == "#microsoft.graph.user":
                    if owner_id not in seen_user_ids:
                        seen_user_ids.add(owner_id)
                        unique_users.append(owner)

                elif owner_type == "#microsoft.graph.group":
                    if owner_id not in seen_group_ids:
                        seen_group_ids.add(owner_id)
                        unique_groups.append(owner)

        user_count = await batch_service.create_user_nodes_batch(unique_users, platform_context)
        group_count = await batch_service.create_group_nodes_batch(unique_groups, platform_context)
        owner_keys = [key for user in unique_users if (key := person_key(user))]
        person_count = len(set(owner_keys))
        person_identity_count = len(owner_keys)
        owner_rel_count = await batch_service.reconcile_application_owners(
            snapshots, platform_context
        )

        log_event(
            logger, f"Wrote {owner_rel_count} ownerships by {user_count} users and {group_count} groups"
        )

        # 3.6b Full directory sync (opt-in via platform config). Streams the WHOLE
        # directory and chunk-writes per page, then sweeps stale nodes — see
        # docs/plan. Ordering is users → groups → memberships so every MEMBER_OF
        # endpoint exists before edges are written (MATCH-only, skip-if-missing).
        directory_summary = None
        neo4j_service.conn.execute_write(
            """MERGE (d:DirectoryCoverage {source_platform_id:$platform})
               SET d.memberships=$state,d.attempted_at=datetime()""",
            {"platform":platform_id,"state":"Stale" if sync_directory and sync_memberships else "Disabled"},
        )
        if sync_directory:
            directory_summary = await self._sync_directory(
                task_id, connector, batch_service, platform_context, scan_id, sync_memberships,
                principal_ids=list(full_sps),
            )
            from app.integrations.entraid.services.guest_links import collect_homes

            self.update_progress(task_id, "reading_guests", 94, "Reading the home accounts of external users")
            directory_summary["guest_homes"] = await collect_homes(connector, neo4j_service.conn, platform_id)

        from app.integrations.entraid.services.delegation_sync import sync_delegations
        self.update_progress(task_id, "delegated_consent", 94, "Reconciling delegated consent")
        delegation_summary = await sync_delegations(
            connector, neo4j_service.conn, platform_context, grants=resources['delegated_grants']
        )

        # 3.7 Scope tree: CONTAINS edges from the tenant to everything it scopes
        self.update_progress(task_id, "scope_links", 94, "Updating tenant links")
        contains_count = await batch_service.create_contains_relationships_batch(platform_context)
        logger.info(f"[Task {task_id}] CONTAINS: {contains_count}")

        # Attributes no longer collected are removed; users and groups only carry
        # them when the whole directory is read.
        unread = ["user", "group", "service_principal", "application"] if not attributes else (
            [] if sync_directory else ["user", "group"])
        cleared = await asyncio.to_thread(batch_service.clear_extra_attributes, unread, platform_id) if unread else 0
        if attributes:
            attributes.report()

        self.update_progress(task_id, "finalizing", 95, "Finalizing")

        result = {
            "status": "success",
            "scan_id": scan_id,
            "platform_id": platform.id,
            "platform_type": platform.platform_type,
            "entities_scanned": len(applications),
            "details": {
                "download_seconds": resources["download_seconds"],
                "service_principals": {"nodes": sp_count},
                "app_registrations": {"nodes": app_reg_count, "has_registration": has_reg_count, "realizes": realizes_count},
                "workload_personas": {"nodes": workload_count, "has_identity": workload_identity_count},
                "delegations": delegation_summary,
                "deleted_applications": app_sweep,
                "permissions": {
                    "nodes": perm_count,
                    "requested": requests_count,
                    "granted": granted_count,
                    "defined_by": defined_count,
                },
                "credentials": {
                    "certificates": cert_count,
                    "secrets": secret_count,
                    "has_credential": cred_rel_count,
                },
                "owners": {
                    "users": user_count,
                    "groups": group_count,
                    "person_personas": person_count,
                    "has_identity": person_identity_count,
                    "owned_by": owner_rel_count,
                    "failed": sum(row["ids"] is None for row in snapshots),
                    "complete": sum(row["ids"] is not None for row in snapshots),
                },
                "scope": {"contains": contains_count},
                "directory": directory_summary or {"synced": False},
                "attributes": {**attributes.summary(), "cleared": cleared} if attributes else {"collected": False, "cleared": cleared},
            },
        }

        self.update_progress(task_id, "completed", 100, "Scan completed successfully")
        logger.info(f"[Task {task_id}] Complete: {result}")
        return result

    async def _sync_directory(
        self, task_id: str, connector: EntraIDCollector, batch_service,
        platform_context: Dict, scan_id: str, sync_memberships: bool,
        principal_ids: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Bring users, groups and memberships in line with Entra.

        Users and groups are listed and upserted, stamping `scan_id`. Every group's
        members are read too, but compared with the graph so only differences are
        written: nearly all of the ~22M edges are unchanged between polls. Nodes not
        stamped by this run are swept at the end.
        """
        logger.info(f"[Task {task_id}] Directory sync (memberships={sync_memberships})")
        timings: Dict[str, float] = {}

        self.update_progress(task_id, "syncing_users", 86, "Syncing directory users")
        started = monotonic()
        users_written = 0
        async for kind, users in connector.stream_all_users():
            if kind == "page" and users:
                users_written += await _offload(
                    batch_service.create_user_nodes_batch, users, platform_context, scan_marker=scan_id
                )
        timings["users"] = round(monotonic() - started, 1)

        self.update_progress(task_id, "syncing_groups", 90, "Syncing directory groups")
        started = monotonic()
        group_ids: List[str] = []
        groups_written = 0
        async for groups in connector.stream_group_list():
            group_ids.extend(g["id"] for g in groups)
            groups_written += await _offload(
                batch_service.create_group_nodes_batch, groups, platform_context, scan_marker=scan_id
            )
        timings["groups"] = round(monotonic() - started, 1)

        summary: Dict[str, Any] = {"synced": True, "users": users_written, "groups": groups_written}
        state, members, other_gaps = "Disabled", {}, False
        if sync_memberships:
            started = monotonic()
            members = await self._sync_memberships(
                task_id, connector, batch_service, platform_context, scan_id, group_ids)
            # Graph leaves service principals out of group member lists: read their groups.
            principals = await self._sync_memberships(
                task_id, connector, batch_service, platform_context, scan_id, list(principal_ids),
                side="service_principal")
            members["service_principals"] = principals
            unread = members["reads"]["unread"]
            other_gaps = bool(members["unresolved"] or principals["unresolved"] or principals["reads"]["unread"])
            state = "Partial" if unread or other_gaps else "Complete"
            # Groups whose member list kept expiring keep their previous members and are
            # flagged, so consumers can skip only what depends on them (see coverage.py).
            await asyncio.to_thread(batch_service.flag_unread_groups, unread, platform_context)
            members["unread_groups"] = len(unread)
            timings["memberships"] = round(monotonic() - started, 1)

        # Sweep only after a complete pull, so an interrupted run never deletes live data.
        self.update_progress(task_id, "sweeping_directory", 94, "Removing deleted users and groups")
        started = monotonic()
        summary["swept"] = await batch_service.sweep_stale_directory_nodes(scan_id, platform_context)
        timings["sweep"] = round(monotonic() - started, 1)

        # No per-edge scan marker: every edge left in the graph was compared this run.
        batch_service.conn.execute_write(
            """MERGE (d:DirectoryCoverage {source_platform_id:$platform})
               SET d.memberships=$state,d.seen=$seen,d.resolved=$resolved,d.collected_at=datetime(),
                   d.unread_groups=$unread,d.unread_only=$unread_only
               REMOVE d.scan_marker,d.mode,d.full_sync_at,d.users_delta_link,d.groups_delta_link""",
            {"platform": platform_context["platform_id"], "state": state, "seen": members.get("seen", 0),
             "resolved": members.get("seen", 0) - members.get("unresolved", 0),
             "unread": members.get("unread_groups", 0),
             "unread_only": state == "Partial" and not other_gaps},
        )
        summary.update(membership_collection=state, memberships=members, seconds=timings)
        logger.info(f"[Task {task_id}] Directory: {summary}")
        return summary

    async def _sync_memberships(
        self, task_id: str, connector: EntraIDCollector, batch_service,
        platform_context: Dict, scan_id: str, group_ids: List[str], side: str = "group",
    ) -> Dict[str, Any]:
        """Read every group's members (or every service principal's groups) and apply
        only the differences."""
        counts: Dict[str, Any] = {"groups_compared": 0, "seen": 0, "added": 0, "removed": 0, "unresolved": 0}
        reads: Dict[str, int] = {}
        unwritten: List[Dict] = []
        write_lock = asyncio.Lock()  # edge writes lock shared member nodes; don't deadlock ourselves

        async def apply(live: Dict[str, List[Dict]]):
            diff = batch_service.diff_group_memberships if side == "group" else batch_service.diff_principal_memberships
            added, removed = await asyncio.to_thread(diff, live, platform_context)
            async with write_lock:
                if removed:
                    counts["removed"] += await asyncio.to_thread(
                        batch_service.delete_group_memberships, removed, platform_context)
                if added:
                    written = await _offload(
                        batch_service.create_group_membership_relationships_batch, added, platform_context)
                    counts["added"] += written
                    if side != "group":
                        # A group created after the group list was read: the next poll adds it.
                        counts["unresolved"] += len(added) - written
                    elif written < len(added):
                        unwritten.extend(added)
            counts["groups_compared"] += len(live)
            counts["seen"] += sum(map(len, live.values()))
            self.update_progress(
                task_id, "syncing_memberships", 92,
                f"Compared {counts['groups_compared']:,} of {len(group_ids):,} "
                + ("groups" if side == "group" else "service principals' groups"))

        self.update_progress(task_id, "syncing_memberships", 92, "Comparing group memberships")
        pending: Dict[str, List[Dict]] = {}
        size = 0
        applying: Set[asyncio.Task] = set()

        async def drain(limit: int):
            while len(applying) > limit:
                done, _ = await asyncio.wait(applying, return_when=asyncio.FIRST_COMPLETED)
                applying.difference_update(done)
                for task in done:
                    task.result()

        try:
            async for groups in connector.stream_group_members(group_ids, reads, side=side):
                pending.update(groups)
                size += sum(map(len, groups.values()))
                if size >= 50_000 or len(pending) >= 2_000:
                    applying.add(asyncio.ensure_future(apply(pending)))
                    pending, size = {}, 0
                    await drain(3)
            if pending:
                applying.add(asyncio.ensure_future(apply(pending)))
            await drain(0)
        finally:
            if applying:  # failure path: let running writes settle before the poll reports it
                await asyncio.gather(*applying, return_exceptions=True)

        if unwritten:
            # Usually objects created after their kind was listed: fetch them, then retry.
            missing = set(await asyncio.to_thread(batch_service.missing_members, unwritten, platform_context))
            found = await connector.fetch_members_by_ids(sorted(missing))
            if found["user"]:
                await _offload(batch_service.create_user_nodes_batch, found["user"], platform_context, scan_marker=scan_id)
            if found["group"]:
                await _offload(batch_service.create_group_nodes_batch, found["group"], platform_context, scan_marker=scan_id)
            if found["service_principal"]:
                await _offload(batch_service.create_service_principal_nodes_batch,
                               found["service_principal"], platform_context)
            live_ids = {row.get("id") or row.get("object_id") for rows in found.values() for row in rows}
            retry = [e for e in unwritten if e["member_id"] in missing and e["member_id"] in live_ids]
            written = await _offload(
                batch_service.create_group_membership_relationships_batch, retry, platform_context)
            counts["added"] += written
            counts["unresolved"] = len(retry) - written
            counts["created_during_run"] = len(live_ids)
            counts["deleted_during_run"] = len(missing - live_ids)
        return {**counts, "reads": reads}

    async def _collect_owners_parallel(
        self, task_id: str, connector: EntraIDCollector, applications: List[Dict]
    ) -> Dict[str, Optional[List[Dict]]]:
        """Collect owners for all apps concurrently (keyed by app object_id)."""
        owners_by_obj_id: Dict[str, Optional[List[Dict]]] = {}
        semaphore = asyncio.Semaphore(30)

        async def fetch(app: Dict):
            obj_id = app.get("id")
            async with semaphore:
                try:
                    return obj_id, await connector.get_application_owners(obj_id)
                except Exception as e:
                    logger.warning(
                        f"[Task {task_id}] Owner fetch failed for app {obj_id}: {e}",
                        extra={"security_event": f"Could not read the owners of app {obj_id}: {type(e).__name__}"},
                    )
                    return obj_id, None

        results = await asyncio.gather(*[fetch(app) for app in applications], return_exceptions=True)
        for r in results:
            if not isinstance(r, Exception):
                obj_id, owners = r
                owners_by_obj_id[obj_id] = owners

        return owners_by_obj_id
