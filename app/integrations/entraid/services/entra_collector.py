"""
EntraID data collector service.

Reads application registrations, service principals, consent, owners and the
directory from Microsoft Graph through `GraphHttp` (httpx + plain JSON) and maps
the camelCase payloads to the snake_case dicts the writers consume.
"""

import asyncio
import logging
from collections import deque
import os
from datetime import datetime, timedelta
from time import monotonic
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.workers.task_log import log_event
from azure.core.credentials import AccessToken
from azure.identity import ClientSecretCredential, DefaultAzureCredential

from .graph_http import (GraphError, GraphHttp, GraphObject,  # noqa: F401 - re-exported
                         _is_retryable_exception, api_retry_decorator)

logger = logging.getLogger(__name__)

MS_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
# How often a member list is read again from the start after its next-page link expired,
# and how long to wait before each new start. A list still unread after that is left
# as it was in the graph and reported, rather than failing the poll.
PAGE_RESTARTS = 5
RESTART_DELAYS = (2.0, 10.0, 30.0, 60.0, 120.0)
# A next-page link queued longer than this is not used: Graph may have expired it, and
# reading the first page again is cheaper than a restart.
LINK_MAX_AGE = 60.0

# Stored because lists filter on them, rules may read them, or account matching
# needs them. Everything else about a user is read live (`live_details.py`).
USER_DIRECTORY_FIELDS = {
    "account_enabled": "accountEnabled",
    "department": "department",
    "job_title": "jobTitle",
    "created_datetime": "createdDateTime",
    "last_password_change_datetime": "lastPasswordChangeDateTime",
    "on_premises_sync_enabled": "onPremisesSyncEnabled",
    "on_premises_security_identifier": "onPremisesSecurityIdentifier",
}
USER_SELECT = "id,userPrincipalName,displayName,mail,userType,externalUserState," + ",".join(
    USER_DIRECTORY_FIELDS.values())
GROUP_SELECT = "id,displayName,mail,mailEnabled,securityEnabled"

# Fields each owner kind exposed when read through the SDK models; kept so the
# owner dicts handed to the writers keep the same keys.
OWNER_FIELDS = {
    "#microsoft.graph.user": (("display_name", "displayName"), ("mail", "mail"),
                              ("user_principal_name", "userPrincipalName"), ("user_type", "userType")),
    "#microsoft.graph.group": (("display_name", "displayName"), ("mail", "mail"),
                               ("mail_enabled", "mailEnabled"), ("security_enabled", "securityEnabled")),
    "#microsoft.graph.servicePrincipal": (("display_name", "displayName"),),
}


def _iso(value: Optional[str]) -> Optional[str]:
    """Graph timestamp → the ISO form the SDK produced (microseconds, +00:00)."""
    return datetime.fromisoformat(value).isoformat() if value else None


class StaticTokenCredential:
    """Credential that returns a pre-obtained bearer token (valid for about an hour)."""

    def __init__(self, token: str):
        self.token = token
        self.expires_on = int((datetime.now() + timedelta(hours=1)).timestamp())

    def get_token(self, *scopes, **kwargs) -> AccessToken:
        return AccessToken(self.token, self.expires_on)


class EntraIDCollector:
    """Collector for EntraID application registration and directory data."""

    attributes = None  # additional attributes to keep (`attributes.Plan`)

    def __init__(
        self,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        access_token: Optional[str] = None,
        credential=None,
        attributes=None,
    ):
        self.attributes = attributes
        self._service_principal_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        self._delegated_grants: List[Dict[str, Any]] = []
        if credential is None:
            credential = self._select_credential(tenant_id, client_id, client_secret, access_token)
        self.graph = GraphHttp(credential)

    @staticmethod
    def _select_credential(tenant_id=None, client_id=None, client_secret=None, access_token=None):
        """Credential precedence: explicit secret, bearer token, settings, az login."""
        if tenant_id and client_id and client_secret:
            logger.info(f"Using explicit Client Secret credential for tenant {tenant_id[:8]}...")
            return ClientSecretCredential(tenant_id=tenant_id, client_id=client_id, client_secret=client_secret)
        token = access_token or os.environ.get("AZURE_ACCESS_TOKEN")
        if token:
            logger.info("Using bearer token for authentication")
            return StaticTokenCredential(token)
        if settings.AZURE_CLIENT_ID and settings.AZURE_CLIENT_SECRET and settings.AZURE_TENANT_ID:
            logger.info("Using Client Secret credential from settings for authentication")
            return ClientSecretCredential(
                tenant_id=settings.AZURE_TENANT_ID,
                client_id=settings.AZURE_CLIENT_ID,
                client_secret=settings.AZURE_CLIENT_SECRET,
            )
        logger.info("Using DefaultAzureCredential (az login)")
        return DefaultAzureCredential()

    async def aclose(self) -> None:
        await self.graph.aclose()

    # ── Serializers: Graph JSON (camelCase) → writer dicts (snake_case) ──────────

    def _serialize_application(self, app: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": app.get("id"),
            "app_id": app.get("appId"),
            "display_name": app.get("displayName"),
            "created_datetime": _iso(app.get("createdDateTime")),
            "publisher_domain": app.get("publisherDomain"),
            "sign_in_audience": app.get("signInAudience"),
            "description": app.get("description") or "",
            "required_resource_access": self._serialize_required_resource_access(app.get("requiredResourceAccess")),
            "key_credentials": self._serialize_key_credentials(app.get("keyCredentials")),
            "password_credentials": self._serialize_password_credentials(app.get("passwordCredentials")),
            "web_redirect_uris": (app.get("web") or {}).get("redirectUris") or [],
            "spa_redirect_uris": (app.get("spa") or {}).get("redirectUris") or [],
        }

    def _serialize_service_principal(self, sp: Dict[str, Any]) -> Dict[str, Any]:
        """`app_owner_organization_id` is the home tenant of the underlying AppReg."""
        return {
            "id": sp.get("id"),
            "app_id": sp.get("appId"),
            "display_name": sp.get("displayName"),
            "service_principal_type": sp.get("servicePrincipalType"),
            "account_enabled": sp.get("accountEnabled"),
            "app_role_assignment_required": sp.get("appRoleAssignmentRequired"),
            "app_owner_organization_id": sp.get("appOwnerOrganizationId") or None,
        }

    def _serialize_required_resource_access(self, resources) -> List[Dict[str, Any]]:
        return [
            {
                "resource_app_id": resource.get("resourceAppId"),
                "resource_access": [
                    {"id": access.get("id") or "", "type": access.get("type")}
                    for access in resource.get("resourceAccess") or []
                ],
            }
            for resource in resources or []
        ]

    def _serialize_key_credentials(self, key_credentials) -> List[Dict[str, Any]]:
        return [
            {
                "key_id": cert.get("keyId"),
                # Graph sends Edm.Binary as base64 text; the SDK passed it through undecoded.
                "custom_key_identifier": cert.get("customKeyIdentifier") or "",
                "display_name": cert.get("displayName") or "",
                "start_datetime": _iso(cert.get("startDateTime")),
                "end_datetime": _iso(cert.get("endDateTime")),
            }
            for cert in key_credentials or []
        ]

    def _serialize_password_credentials(self, password_credentials) -> List[Dict[str, Any]]:
        return [
            {
                "key_id": secret.get("keyId"),
                "display_name": secret.get("displayName") or "",
                "start_datetime": _iso(secret.get("startDateTime")),
                "end_datetime": _iso(secret.get("endDateTime")),
                "hint": secret.get("hint") or "",
            }
            for secret in password_credentials or []
        ]

    # ── Applications, service principals, consent ─────────────────────────────

    async def _collect_all_apps_streaming(self) -> List[Dict[str, Any]]:
        applications: List[Dict[str, Any]] = []
        raw: Dict[str, Dict[str, Any]] = {}
        page_count = 0
        async for page in self.graph.pages("/applications?$top=999"):
            page_count += 1
            applications.extend(self._serialize_application(app) for app in page)
            if self.attributes:
                raw.update((app.get("id"), app) for app in page)
            log_event(logger, f"App registrations page {page_count}: {len(page)} read, {len(applications)} in total")
        log_event(logger, f"App registrations read: {len(applications)}")
        if self.attributes:
            # Directory extensions only come when selected by name.
            if self.attributes.extensions["application"]:
                async for page in self.graph.pages(
                    f"/applications?$top=999&$select=id{self.attributes.select('application')}"
                ):
                    for row in page:
                        raw.setdefault(row.get("id"), {}).update(row)
            for app in applications:
                app["extra"] = self.attributes.extract("application", raw.get(app["id"]) or {})
        return applications

    async def collect_all_service_principals(self) -> Dict[str, Dict[str, Any]]:
        """All service principals keyed by object id (for SP nodes)."""
        service_principals: Dict[str, Dict[str, Any]] = {}
        page_count = 0
        extra = self.attributes.select("service_principal") if self.attributes else ""
        async for page in self.graph.pages(
            "/servicePrincipals?$top=999&$select=id,appId,displayName,servicePrincipalType,"
            "accountEnabled,appRoleAssignmentRequired,appOwnerOrganizationId" + extra
        ):
            page_count += 1
            for sp in page:
                data = self._serialize_service_principal(sp)
                if self.attributes:
                    data["extra"] = self.attributes.extract("service_principal", sp)
                service_principals[data["id"]] = data
            log_event(logger, f"Service principals page {page_count}: {len(page)} read, {len(service_principals)} in total")
        log_event(logger, f"Service principals read: {len(service_principals)}")
        return service_principals

    async def get_service_principal_for_app(self, app_id: str) -> Optional[Dict[str, Any]]:
        """Resource SP for an appId with its permission definitions, cached.

        Returns the SP fields plus camelCase `appRoles` and `oauth2PermissionScopes`,
        which `EntraIdProcessor._resolve_permission` reads to name permissions of
        APIs outside the built-in Microsoft Graph catalog.
        """
        if app_id in self._service_principal_cache:
            return self._service_principal_cache[app_id]
        try:
            response = await self.graph.get(
                f"/servicePrincipals?$filter=appId eq '{app_id}'"
                "&$select=id,appId,displayName,servicePrincipalType,accountEnabled,"
                "appRoleAssignmentRequired,appOwnerOrganizationId,appRoles,oauth2PermissionScopes"
            )
        except Exception as e:
            logger.warning(
                f"Error collecting service principal for app {app_id}: {e}",
                extra={"security_event": f"Could not read the service principal of app {app_id}: {type(e).__name__}"},
            )
            return None  # not cached, so a later call can retry
        rows = (response or {}).get("value") or []
        result = None
        if rows:
            sp = rows[0]
            result = {
                **self._serialize_service_principal(sp),
                "displayName": sp.get("displayName"),
                "appRoles": sp.get("appRoles") or [],
                "oauth2PermissionScopes": sp.get("oauth2PermissionScopes") or [],
            }
        self._service_principal_cache[app_id] = result
        return result

    async def collect_delegated_grants(self) -> List[Dict[str, Any]]:
        """Every delegated grant, individual and tenant-wide, with its resource."""
        grants: List[Dict[str, Any]] = []
        page_count = 0
        async for page in self.graph.pages(
            "/oauth2PermissionGrants?$top=999&$select=id,clientId,consentType,principalId,resourceId,scope"
        ):
            for grant in page:
                if not grant.get("id") or not grant.get("clientId") or not grant.get("resourceId"):
                    raise ValueError("Incomplete delegated grant identity")
                if grant.get("consentType") not in ("Principal", "AllPrincipals"):
                    raise ValueError("Unsupported delegated consent type")
                if grant["consentType"] == "Principal" and not grant.get("principalId"):
                    raise ValueError("Individual consent is missing its user")
                grants.append({
                    "id": grant["id"],
                    "client_id": grant["clientId"],
                    "resource_id": grant["resourceId"],
                    "consent_type": grant["consentType"],
                    "principal_id": grant.get("principalId"),
                    "scopes": (grant.get("scope") or "").split(),
                })
            page_count += 1
            log_event(logger, f"Delegated consent page {page_count}: {len(grants)} grants in total")
        return grants

    async def _collect_oauth2_grants_streaming(self) -> Dict[str, set]:
        # Legacy client → admin-consented scopes map; complete records stay on
        # `_delegated_grants` for the delegated-consent synchronizer.
        self._delegated_grants = await self.collect_delegated_grants()
        consent_map: Dict[str, set] = {}
        for grant in self._delegated_grants:
            if grant["consent_type"] == "AllPrincipals":
                consent_map.setdefault(grant["client_id"], set()).update(grant["scopes"])
        return consent_map

    async def _collect_app_role_assignments_streaming(self) -> Dict[str, List[Dict[str, Any]]]:
        """Microsoft Graph application permissions granted to service principals."""
        found = await self.graph.get(f"/servicePrincipals?$filter=appId eq '{MS_GRAPH_APP_ID}'&$select=id")
        rows = (found or {}).get("value") or []
        if not rows:
            log_event(logger, "Microsoft Graph service principal not found in tenant", logging.WARNING)
            return {}
        msgraph_sp_id = rows[0]["id"]
        assignments_by_principal: Dict[str, List[Dict[str, Any]]] = {}
        total = 0
        async for page in self.graph.pages(
            f"/servicePrincipals/{msgraph_sp_id}/appRoleAssignedTo?$top=999"
            "&$select=id,appRoleId,principalId,principalType,resourceId,resourceDisplayName"
        ):
            for assignment in page:
                if assignment.get("principalType") != "ServicePrincipal":
                    continue
                principal_id = str(assignment.get("principalId"))
                assignments_by_principal.setdefault(principal_id, []).append({
                    "assignment_id": assignment.get("id"),
                    "app_role_id": str(assignment.get("appRoleId")),
                    "principal_id": principal_id,
                    "resource_id": str(assignment.get("resourceId")),
                    "resource_display_name": assignment.get("resourceDisplayName"),
                })
                total += 1
        log_event(logger, f"Application permission grants read: {total} for {len(assignments_by_principal)} principals")
        return assignments_by_principal

    async def collect_all_resources_parallel(self) -> Dict[str, Any]:
        """Apps, service principals, delegated grants and app-role assignments, concurrently."""
        timings: Dict[str, float] = {}

        async def timed(name, operation):
            started = monotonic()
            result = await operation
            timings[name] = round(monotonic() - started, 3)
            return result

        apps, full_sps, consent_map, app_role_assignments = await asyncio.gather(
            timed("applications", self._collect_all_apps_streaming()),
            timed("service_principals", self.collect_all_service_principals()),
            timed("oauth2_grants", self._collect_oauth2_grants_streaming()),
            timed("app_roles", self._collect_app_role_assignments_streaming()),
        )
        sp_lookup = {
            sp["app_id"]: {"object_id": sp["id"], "type": sp.get("service_principal_type")}
            for sp in full_sps.values() if sp.get("app_id")
        }
        logger.info(
            f"Collection complete: {len(apps)} apps, {len(sp_lookup)} SPs, "
            f"{sum(len(v) for v in consent_map.values())} OAuth2 consents, "
            f"{sum(len(v) for v in app_role_assignments.values())} app role assignments"
        )
        return {
            "applications": apps,
            "download_seconds": timings,
            "full_service_principals": full_sps,
            "service_principals": sp_lookup,
            "oauth2_consents": consent_map,
            "delegated_grants": self._delegated_grants,
            "app_role_assignments": app_role_assignments,
        }

    # ── Owners ────────────────────────────────────────────────────────────────

    async def _fetch_application_owners(self, app_object_id: str, next_link: Optional[str] = None):
        return await self.graph.get(next_link or f"/applications/{app_object_id}/owners")

    async def get_application_owners(self, app_object_id: str) -> List[Dict[str, Any]]:
        """All owners of an application (object id), every page or an error."""
        owners: List[Dict[str, Any]] = []
        seen = set()
        page = await self._fetch_application_owners(app_object_id)
        while True:
            if not isinstance(page, dict) or not isinstance(page.get("value"), list):
                raise ValueError("Incomplete owner response")
            for owner in page["value"]:
                kind = owner.get("@odata.type")
                if not owner.get("id") or not kind:
                    raise ValueError("Incomplete owner record")
                row = {"id": owner["id"], "@odata.type": kind}
                for key, field in OWNER_FIELDS.get(kind, ()):
                    row[key] = owner.get(field)
                owners.append(row)
            link = page.get("@odata.nextLink")
            if not link:
                return owners
            if link in seen:
                raise ValueError("Repeated owners page")
            seen.add(link)
            page = await self._fetch_application_owners(app_object_id, link)

    # ── Low-volume helpers used by the delegation collector ───────────────────

    async def _fetch_delta_page(self, url: str, response_type=None):
        """GET a Graph URL as an SDK-style object (`.value`, `.odata_next_link`).

        `response_type` is accepted for older callers and ignored.
        """
        headers = {"ConsistencyLevel": "eventual"} if "/transitiveMembers/microsoft.graph.user" in url else None
        return GraphObject.wrap(await self.graph.get(url, headers=headers))

    async def fetch_directory_objects_by_ids(self, ids, types=None):
        """Resolve principal types in bounded batches (getByIds is read-only)."""
        body: Dict[str, Any] = {"ids": list(ids)}
        if types:
            body["types"] = list(types)
        response = await self.graph.post("/directoryObjects/getByIds", body)
        if not isinstance(response, dict) or not isinstance(response.get("value"), list):
            raise RuntimeError("Directory principal lookup returned an incomplete collection")
        return [GraphObject(row) for row in response["value"]]

    # ── Directory: users, groups, memberships ─────────────────────────────────
    #
    # Page users, list groups plainly (999 per page), then read every group's
    # members through JSON $batch in parallel. Graph's `/groups/delta` with members
    # is deliberately not used: enumerating it took ~5 h for this tenant, and a
    # replay of ~3 h of changes re-sent the same groups on every page for 80+ min.

    @staticmethod
    def _user(u: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": u.get("id"),
            "user_principal_name": u.get("userPrincipalName"),
            "display_name": u.get("displayName"),
            "mail": u.get("mail") or "",
            "external_user_state": u.get("externalUserState"),
            "user_type": u.get("userType") or "Member",
            **{name: u.get(field) for name, field in USER_DIRECTORY_FIELDS.items()},
        }

    @staticmethod
    def _group(g: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": g.get("id"),
            "display_name": g.get("displayName"),
            "mail": g.get("mail") or "",
            "mail_enabled": g.get("mailEnabled") or False,
            "security_enabled": g.get("securityEnabled") or False,
        }

    @staticmethod
    def _member_type(odata_type: Optional[str]) -> Optional[str]:
        """Graph member type → writer type; None for kinds the graph does not model."""
        kind = (odata_type or "").lower()
        if kind.endswith(".group"):
            return "group"
        if kind.endswith(".serviceprincipal"):
            return "service_principal"
        if kind.endswith(".user") or not kind:
            return "user"
        return None  # devices, org contacts, …

    async def stream_all_users(self):
        """Yield ``('page', [user_dict, ...])`` for every page of directory users."""
        page_count = 0
        total = 0
        plan = self.attributes
        select = USER_SELECT + (plan.select("user") if plan else "")
        top = plan.page_size("user") if plan else 999
        async for page in self.graph.pages(f"/users?$select={select}&$top={top}", prefetch=True):
            page_count += 1
            users = [self._user(u) for u in page]
            if plan:
                for user, row in zip(users, page):
                    user["extra"] = plan.extract("user", row)
            total += len(users)
            log_event(logger, f"Users page {page_count}: {len(users)} read, {total} in total")
            yield ("page", users)
        log_event(logger, f"Users read: {total}")

    async def stream_group_list(self):
        """Yield lists of group dicts (no members), 999 per page."""
        total = 0
        plan = self.attributes
        select = GROUP_SELECT + (plan.select("group") if plan else "")
        async for page in self.graph.pages(f"/groups?$select={select}&$top=999", prefetch=True):
            total += len(page)
            groups = [self._group(g) for g in page]
            if plan:
                for group, row in zip(groups, page):
                    group["extra"] = plan.extract("group", row)
            yield groups
        log_event(logger, f"Groups read: {total}")

    def _member_edges(self, gid: str, rows: List[Dict], stats: Dict[str, int]) -> List[Dict[str, str]]:
        edges = []
        for m in rows:
            member_type = self._member_type(m.get("@odata.type"))
            if member_type is None:
                stats["unmodeled"] += 1
            elif m.get("id"):
                edges.append({"member_id": m["id"], "group_id": gid, "member_type": member_type})
        return edges

    def _read_edges(self, side: str, key: str, rows: List[Dict], stats: Dict[str, int]) -> List[Dict[str, str]]:
        if side == "group":
            return self._member_edges(key, rows, stats)
        # The groups a service principal belongs to: Graph leaves service principals
        # out of a group's plain member list, so they are read from their own side.
        return [{"member_id": key, "group_id": row["id"], "member_type": "service_principal"}
                for row in rows if row.get("id")]

    @staticmethod
    def _member_path(side: str, key: str) -> str:
        if side == "group":
            return f"/groups/{key}/members?$select=id&$top=999"
        return f"/servicePrincipals/{key}/memberOf/microsoft.graph.group?$select=id&$top=999"

    async def _members_batch(self, group_ids: List[str], stats: Dict[str, Any], side: str = "group"):
        """First page of up to 20 member lists through one $batch call.

        Returns ``(complete, follow)``: lists fully read, and ``(key, path, edges,
        delay, queued_at)`` for lists with more pages or a throttled/failed sub-request.
        Objects deleted since the listing (404) appear in neither.
        """
        paths = [self._member_path(side, gid) for gid in group_ids]
        response = await self.graph.post("/$batch", {"requests": [
            {"id": str(i), "method": "GET", "url": path} for i, path in enumerate(paths)
        ]})
        answered = {r.get("id"): r for r in (response or {}).get("responses") or []}
        complete: Dict[str, List[Dict[str, str]]] = {}
        follow = []
        for i, gid in enumerate(group_ids):
            sub = answered.get(str(i)) or {}
            status, body = sub.get("status"), sub.get("body") or {}
            if status == 200 and isinstance(body.get("value"), list):
                edges = self._read_edges(side, gid, body["value"], stats)
                if body.get("@odata.nextLink"):
                    follow.append((gid, body["@odata.nextLink"], edges, 0.0, monotonic()))
                else:
                    complete[gid] = edges
            elif status == 404:
                stats["vanished"] += 1
            elif status in (None, 200, 429) or status >= 500:
                stats["retried"] += 1
                try:
                    delay = float((sub.get("headers") or {}).get("Retry-After") or 0)
                except ValueError:
                    delay = 0.0
                follow.append((gid, paths[i], [], min(delay, 120.0), monotonic()))
            else:
                error = body.get("error") or {}
                raise GraphError(status, error.get("code", ""), error.get("message", ""))
        return complete, follow

    async def _members_rest(self, gid: str, path: str, edges: List[Dict[str, str]], delay: float,
                            queued: float, stats: Dict[str, Any], side: str = "group"):
        """Remaining member pages of one group. A next-page link that expired before
        it was used is read again from the first page; a list that keeps expiring is
        reported in ``stats["unread"]`` and left out, so its edges stay as they were."""
        if delay:
            await asyncio.sleep(delay)
        if path.startswith("https://") and monotonic() - queued > LINK_MAX_AGE:
            stats["requeued"] += 1
            path, edges = self._member_path(side, gid), []
        for attempt in range(PAGE_RESTARTS + 1):
            try:
                async for page in self.graph.pages(path, prefetch=True):
                    edges.extend(self._read_edges(side, gid, page, stats))
                return {gid: edges}, []
            except GraphError as exc:
                if exc.response_status_code == 404:
                    stats["vanished"] += 1
                    return {}, []
                if exc.code != "Directory_ExpiredPageToken":
                    raise
                if attempt == PAGE_RESTARTS:
                    stats["unread"].append(gid)
                    logger.warning(f"Member list of {side} {gid} kept expiring; keeping its previous members")
                    return {}, []
                stats["restarted"] += 1
                await asyncio.sleep(RESTART_DELAYS[min(attempt, len(RESTART_DELAYS) - 1)])
                path, edges = self._member_path(side, gid), []

    async def stream_group_members(self, group_ids: List[str], stats: Dict[str, Any],
                                   concurrency: int = 32, batch_size: int = 20, side: str = "group"):
        """Yield ``{group_id: edges}`` for completely read groups, as reads complete.

        A group appears once, with all its members, so a caller may treat anything
        absent from its list as removed. Large groups continue as their own tasks
        and start before new batches, so they overlap the rest of the run. Groups
        that could not be read are listed in ``stats["unread"]`` and never yielded.
        """
        for key in ("vanished", "unmodeled", "retried", "restarted", "requeued"):
            stats.setdefault(key, 0)
        stats.setdefault("unread", [])
        chunks = iter([group_ids[i:i + batch_size] for i in range(0, len(group_ids), batch_size)])
        # Oldest first: a next-page link that waits too long expires.
        follow: deque = deque()
        inflight = set()

        def fill():
            while len(inflight) < concurrency:
                if follow:
                    work = self._members_rest(*follow.popleft(), stats, side)
                else:
                    chunk = next(chunks, None)
                    if chunk is None:
                        return
                    work = self._members_batch(chunk, stats, side)
                inflight.add(asyncio.ensure_future(work))

        fill()
        try:
            while inflight:
                done, _ = await asyncio.wait(inflight, return_when=asyncio.FIRST_COMPLETED)
                inflight.difference_update(done)
                results = [task.result() for task in done]
                for _, more in results:
                    follow.extend(more)
                fill()
                for complete, _ in results:
                    if complete:
                        yield complete
        finally:
            for task in inflight:
                task.cancel()

    async def fetch_members_by_ids(self, ids: List[str]) -> Dict[str, List[Dict[str, Any]]]:
        """Directory objects created after their kind was listed, as writer dicts."""
        found: Dict[str, List[Dict[str, Any]]] = {"user": [], "group": [], "service_principal": []}
        convert = {"user": self._user, "group": self._group,
                   "service_principal": self._serialize_service_principal}
        for i in range(0, len(ids), 1000):
            page = await self.graph.post("/directoryObjects/getByIds", {
                "ids": ids[i:i + 1000], "types": ["user", "group", "servicePrincipal"]})
            for row in page["value"]:
                kind = self._member_type(row.get("@odata.type"))
                if kind:
                    found[kind].append(convert[kind](row))
        return found
