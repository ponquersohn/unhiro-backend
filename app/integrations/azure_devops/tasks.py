from typing import ClassVar

from app.db.neo4j import get_neo4j
from app.db.postgres import SessionLocal
from app.integrations.base import PlatformTask
from app.models.db import Platform
from app.services.microsoft import assigned, linked_tenant
from app.workers.base_task import BaseTask

from .client import PREVIEW, Incomplete, Reader, client
from .collector import collect, guid
from .graph import publish


class DevOpsPollTask(PlatformTask):
    name = "app.integrations.azure_devops.tasks.DevOpsPollTask"
    label = "Azure DevOps inventory and access"
    description = "Read the selected projects, resolve pipeline authorizations and link workloads."
    estimated_duration_seconds = 900
    accepted_credential_types: ClassVar = [
        "token",
        "client_secret",
        "certificate",
        "msi",
        "workload_identity",
    ]
    before_start = BaseTask.before_start

    def run(self, platform_id, **kwargs):
        with SessionLocal() as db:
            platform = db.get(Platform, platform_id)
            if (
                not platform
                or not platform.enabled
                or platform.platform_type != "azure_devops"
            ):
                raise ValueError("Invalid Azure DevOps platform")
            cfg = platform.config
            if (
                not cfg.get("projects")
                or linked_tenant(db, cfg["linked_platform_id"]) != cfg["tenant_id"]
            ):
                raise ValueError("Check project selection and linked tenant")
            auth = assigned(db, platform_id, self.name)
            if auth["kind"] not in self.accepted_credential_types:
                raise ValueError("Unsupported Azure DevOps credential")
        snapshots = []
        try:
            with client(auth) as http:
                reader = Reader(http, cfg["organization"])
                organization_id = guid(
                    reader.one("connectionData", version=PREVIEW).get("instanceId")
                )
                if not organization_id:
                    raise Incomplete("Missing organization identifier")
                for index, selected in enumerate(cfg["projects"]):
                    self.update_progress(
                        self.request.id,
                        "collection",
                        90 * index / len(cfg["projects"]),
                        f"Reading project {index + 1} of {len(cfg['projects'])}",
                    )
                    snapshots.append(collect(reader, selected))
        except Incomplete as exc:
            raise ValueError(f"Unable to read selected project ({exc})") from None
        except Exception:  # noqa: BLE001 - prevent SDK errors from leaking response bodies
            raise RuntimeError(
                "Azure DevOps collection failed. Check credential and tenant settings."
            ) from None
        self.update_progress(
            self.request.id, "inventory", 95, "Publishing inventory and coverage"
        )
        # Discard reads from a selection changed or disabled while this job was running.
        with SessionLocal() as db:
            current = db.get(Platform, platform_id)
            if not current or not current.enabled or current.config != cfg:
                raise ValueError("Platform selection changed during collection")
        publish(get_neo4j(), platform_id, cfg, snapshots, organization_id)
        return [{"counts": dict(s.counts), "warnings": s.warnings} for s in snapshots]
