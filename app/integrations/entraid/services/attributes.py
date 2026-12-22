"""Additional Entra attributes, collected when a platform turns on `collect_attributes`.

Covers standard Graph properties the poll does not otherwise keep, on-premises
extension attributes 1-15, directory extensions (`extension_<appid>_<name>`) and
custom security attributes. Each value is stored on its node as `extra_<name>`;
`extra_keys` lists those properties and `extra_names` their Graph names, so a
later poll can drop the ones that went away and the UI can label them.
"""

import json
import logging
import re
from typing import Any, Dict, Iterable, List, Optional

from app.workers.task_log import log_event

from .graph_http import GraphError

logger = logging.getLogger(__name__)

USER, GROUP, SERVICE_PRINCIPAL, APPLICATION = "user", "group", "service_principal", "application"
KINDS = (USER, GROUP, SERVICE_PRINCIPAL, APPLICATION)
CUSTOM = "customSecurityAttributes"
ON_PREMISES = "onPremisesExtensionAttributes"

# Properties the list endpoints return when selected and the poll does not
# already store. Properties Graph only returns for a single object are left out.
STANDARD = {
    USER: [
        "ageGroup", "assignedLicenses", "businessPhones", "city", "companyName", "consentProvidedForMinor",
        "country", "creationType", "employeeHireDate", "employeeId", "employeeOrgData", "employeeType",
        "externalUserStateChangeDateTime", "faxNumber", "givenName", "identities", "imAddresses",
        "legalAgeGroupClassification", "mailNickname", "mobilePhone", "officeLocation",
        "onPremisesDistinguishedName", "onPremisesDomainName", "onPremisesImmutableId",
        "onPremisesLastSyncDateTime", "onPremisesSamAccountName", "onPremisesUserPrincipalName",
        "otherMails", "passwordPolicies", "postalCode", "preferredDataLocation", "preferredLanguage",
        "proxyAddresses", "securityIdentifier", "showInAddressList", "signInSessionsValidFromDateTime",
        "state", "streetAddress", "surname", "usageLocation",
    ],
    GROUP: [
        "classification", "createdDateTime", "description", "expirationDateTime", "groupTypes",
        "isAssignableToRole", "mailNickname", "membershipRule", "membershipRuleProcessingState",
        "onPremisesDomainName", "onPremisesLastSyncDateTime", "onPremisesSamAccountName",
        "onPremisesSecurityIdentifier", "onPremisesSyncEnabled", "preferredDataLocation", "proxyAddresses",
        "renewedDateTime", "securityIdentifier", "theme", "visibility",
    ],
    SERVICE_PRINCIPAL: [
        "alternativeNames", "appDescription", "appDisplayName", "applicationTemplateId", "description",
        "disabledByMicrosoftStatus", "homepage", "info", "loginUrl", "logoutUrl", "notes",
        "notificationEmailAddresses", "preferredSingleSignOnMode", "preferredTokenSigningKeyThumbprint",
        "replyUrls", "samlSingleSignOnSettings", "servicePrincipalNames", "signInAudience", "tags",
        "tokenEncryptionKeyId", "verifiedPublisher",
    ],
    # The application list is read without $select, so these come with it.
    APPLICATION: [
        "api", "applicationTemplateId", "certification", "defaultRedirectUri", "disabledByMicrosoftStatus",
        "groupMembershipClaims", "identifierUris", "info", "isDeviceOnlyAuthSupported", "isFallbackPublicClient",
        "nativeAuthenticationApisEnabled", "notes", "optionalClaims", "parentalControlSettings", "publicClient",
        "requestSignatureVerification", "samlMetadataUrl", "serviceManagementReference",
        "servicePrincipalLockConfiguration", "tags", "tokenEncryptionKeyId", "uniqueName", "verifiedPublisher",
        "web",
    ],
}
# Only some kinds carry these.
SPECIAL = {USER: [ON_PREMISES, CUSTOM], SERVICE_PRINCIPAL: [CUSTOM]}
# Selecting these fails the whole request without the right permission or licence
# (AuditLog.Read.All and Entra ID P1; User-LifeCycleInfo.Read.All), so each is tried once first.
PROBED = {USER: ["signInActivity", "employeeLeaveDateTime"]}
# Values the poll stores already, or that would only repeat them.
SKIP = {"web.redirectUris", "web.redirectUriSettings", "publicClient.redirectUris", "info.logoUrl",
        "api.oauth2PermissionScopes"}
EXTENSION_TARGETS = {"User": USER, "Group": GROUP, "Application": APPLICATION, "ServicePrincipal": SERVICE_PRINCIPAL}
LIST_PATHS = {USER: "/users", GROUP: "/groups", SERVICE_PRINCIPAL: "/servicePrincipals", APPLICATION: "/applications"}
# Keeps request URLs well inside what Graph accepts.
MAX_SELECT = 6000
MAX_DEPTH = 3
ISO_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)?$")


def snake(name: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    text = re.sub(r"[^A-Za-z0-9]+", "_", text)
    return text.strip("_").lower()


def property_name(name: str) -> str:
    """Graph name → node property. Directory extensions drop the owning app's id."""
    match = re.match(r"^extension_[0-9a-f]{32}_(.+)$", name)
    if match:
        return "extra_ext_" + snake(match.group(1))
    if name.startswith(CUSTOM + "."):
        return "extra_csa_" + snake(name[len(CUSTOM) + 1:])
    return "extra_" + snake(name)


def _primitive(value: Any) -> bool:
    return isinstance(value, (str, bool, int, float))


class Plan:
    """What to read for each kind, and how to turn a Graph object into properties."""

    def __init__(self, names: Iterable[str] = ()):
        self.filters = sorted({n.strip().lower() for n in names if n and n.strip()})
        self.fields: Dict[str, List[str]] = {kind: [] for kind in KINDS}
        self.extensions: Dict[str, List[str]] = {kind: [] for kind in KINDS}
        self.extension_dates: set = set()
        self.skipped: Dict[str, str] = {}
        self.found: Dict[str, int] = {kind: 0 for kind in KINDS}
        self.custom_found = 0
        self.prepared = False
        self._choose_fields()

    # ── Filters ──────────────────────────────────────────────────────────

    def wanted(self, name: str, top: str = "") -> bool:
        if not self.filters:
            return True
        lowered, top = name.lower(), top.lower()
        return any(f in (lowered, top) or lowered.startswith(f + ".") for f in self.filters)

    def requested(self, field: str) -> bool:
        """Whether a top-level field can hold anything the filters ask for."""
        if not self.filters:
            return True
        lowered = field.lower()
        if field == ON_PREMISES and any(f.startswith("extensionattribute") for f in self.filters):
            return True
        return any(f == lowered or f.startswith(lowered + ".") or lowered.startswith(f + ".") for f in self.filters)

    def _choose_fields(self) -> None:
        for kind in KINDS:
            self.fields[kind] = [f for f in STANDARD[kind] + SPECIAL.get(kind, []) if self.requested(f)]

    # ── Preparation against the tenant ────────────────────────────────────

    async def prepare(self, graph) -> None:
        """Find the tenant's directory extensions and try the permission-bound fields."""
        try:
            response = await graph.post("/directoryObjects/getAvailableExtensionProperties", {})
            extensions = (response or {}).get("value") or []
        except GraphError as error:
            extensions = []
            self.skipped["directory extensions"] = f"HTTP {error.response_status_code}"
        for extension in extensions:
            name = extension.get("name") or ""
            if not name or not self.requested(name):
                continue
            if (extension.get("dataType") or "").lower() == "datetime":
                self.extension_dates.add(name)
            for target in extension.get("targetObjects") or []:
                kind = EXTENSION_TARGETS.get(target)
                if kind and name not in self.extensions[kind]:
                    self.extensions[kind].append(name)
        for kind, fields in PROBED.items():
            for field in fields:
                if not self.requested(field):
                    continue
                try:
                    await graph.get(f"{LIST_PATHS[kind]}?$top=1&$select=id,{field}")
                    self.fields[kind].append(field)
                except GraphError as error:
                    self.skipped[f"{kind}.{field}"] = f"HTTP {error.response_status_code}"
        for kind in KINDS:
            self._fit(kind)
        self.prepared = True
        total = sum(len(v) for v in self.extensions.values())
        log_event(logger, f"Entra attributes: {total} directory extension fields, "
                          f"{len(self.skipped)} fields left out" + (f" ({self._skipped_text()})" if self.skipped else ""))

    def _skipped_text(self) -> str:
        return ", ".join(f"{k}: {v}" for k, v in sorted(self.skipped.items()))

    def _fit(self, kind: str) -> None:
        """Drop directory extensions that would make the request URL too long."""
        base = len(",".join(self.fields[kind])) if kind != APPLICATION else 0
        kept, length = [], base
        for name in self.extensions[kind]:
            if length + len(name) + 1 > MAX_SELECT:
                self.skipped[f"{kind}.{name}"] = "too many directory extensions; list the ones to keep"
                continue
            kept.append(name)
            length += len(name) + 1
        self.extensions[kind] = kept

    def select(self, kind: str) -> str:
        """Fields to add to the kind's list `$select` (empty for applications, read in full)."""
        names = (self.fields[kind] if kind != APPLICATION else []) + self.extensions[kind]
        return ("," + ",".join(names)) if names else ""

    def page_size(self, kind: str) -> int:
        # Graph caps pages at 500 users when sign-in activity is selected.
        return 500 if kind == USER and "signInActivity" in self.fields[USER] else 999

    # ── Graph object → properties ─────────────────────────────────────────

    def extract(self, kind: str, raw: Dict[str, Any]) -> Dict[str, Any]:
        """`{keys, names, props, dates}` for one object; empty lists clear old values."""
        out: Dict[str, Any] = {"keys": [], "names": [], "props": {}, "dates": []}
        for field in self.fields[kind]:
            value = raw.get(field)
            if field == CUSTOM:
                custom = 0
                for set_name, values in (value or {}).items():
                    if not isinstance(values, dict):
                        continue
                    for attribute, item in values.items():
                        if "@odata" not in attribute:
                            custom += self._put(out, f"{CUSTOM}.{set_name}.{attribute}", item, field)
                self.custom_found += 1 if custom else 0
            elif field == ON_PREMISES:
                for attribute, item in (value or {}).items():
                    if "@odata" not in attribute:
                        self._put(out, attribute, item, field)
            else:
                self._flatten(out, field, value, field, 0)
        for name in self.extensions[kind]:
            self._put(out, name, raw.get(name), name)
        if out["keys"]:
            self.found[kind] += 1
        return out

    def _flatten(self, out: Dict[str, Any], name: str, value: Any, top: str, depth: int) -> None:
        if name in SKIP:
            return
        if isinstance(value, dict) and depth < MAX_DEPTH:
            for key, item in value.items():
                if "@odata" not in key:
                    self._flatten(out, f"{name}.{key}", item, top, depth + 1)
            return
        self._put(out, name, value, top)

    def _put(self, out: Dict[str, Any], name: str, value: Any, top: str) -> int:
        if not self.wanted(name, top):
            return 0
        value = self._storable(value)
        if value is None:
            return 0
        key = property_name(name)
        if key in out["props"]:  # two Graph names map to one property: keep both apart
            key = f"{key}_{len(out['keys'])}"
        out["props"][key] = value
        out["keys"].append(key)
        out["names"].append(name)
        dated = name.lower().endswith("datetime") or name in self.extension_dates
        if dated and isinstance(value, str) and ISO_TIME.match(value):
            out["dates"].append(key)
        return 1

    @staticmethod
    def _storable(value: Any) -> Any:
        """A Neo4j property value: a primitive or a list of one primitive type."""
        if value is None or value == "" or value == [] or value == {}:
            return None
        if _primitive(value):
            return value
        if isinstance(value, list):
            if all(_primitive(v) for v in value) and len({type(v) for v in value}) == 1:
                return value
            return [v if isinstance(v, str) else json.dumps(v, sort_keys=True) for v in value]
        return json.dumps(value, sort_keys=True)

    def summary(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "objects_with_attributes": dict(self.found),
            "directory_extensions": {k: len(v) for k, v in self.extensions.items() if v},
            "skipped": dict(self.skipped),
        }
        if CUSTOM in self.fields[USER] or CUSTOM in self.fields[SERVICE_PRINCIPAL]:
            result["custom_security_attributes"] = self.custom_found
        return result

    def report(self) -> None:
        """Log what was collected, with a hint when custom security attributes stayed empty."""
        log_event(logger, "Entra attributes collected: " + ", ".join(
            f"{count} {kind.replace('_', ' ')}s" for kind, count in self.found.items()))
        if "custom_security_attributes" in self.summary() and not self.custom_found:
            log_event(logger, "No custom security attributes were returned. Graph leaves them out without "
                              "CustomSecAttributeAssignment.Read.All, so check that permission if the tenant uses them.",
                      level=logging.WARNING)


def plan_for(config: Optional[Dict[str, Any]]) -> Optional[Plan]:
    config = config or {}
    if not config.get("collect_attributes"):
        return None
    return Plan(config.get("attribute_names") or [])


def stored(neo4j, label: str, key: str, value: Any, platform_id: Any) -> List[Dict[str, Any]]:
    """The attributes kept on one node, as `[{name, value}]` in collection order."""
    if value is None or platform_id is None:
        return []
    rows = neo4j.execute_query(
        f"MATCH (n:{label} {{{key}: $value, source_platform_id: $platform}}) "
        "WITH n, coalesce(n.extra_keys, []) AS keys "
        "RETURN [i IN range(0, size(keys) - 1) | {name: n.extra_names[i], value: n[keys[i]]}] AS attributes LIMIT 1",
        {"value": value, "platform": platform_id},
    )
    attributes = rows[0]["attributes"] if rows else []
    for item in attributes:
        if hasattr(item["value"], "to_native"):  # Neo4j DateTime
            item["value"] = item["value"].to_native().isoformat()
    return attributes
