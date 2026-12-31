"""Shared graph vocabulary. Native mechanisms stay qualified by their producer."""

import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import import_module

FAMILIES = {
    "Control": "CAN_ACT_AS CAN_MANAGE_ACCESS CAN_MANAGE_CREDENTIALS CAN_ADMINISTER CAN_USE_SIGNING_KEY",
    "Write": "CAN_WRITE",
    "Read": "CAN_READ",
    "Discovery": "CAN_DISCOVER",
    "Operation": "CAN_USE CAN_EXECUTE",
    "Identity": "HAS_ACCOUNT HAS_DEFINITION INSTANCE_OF SYNCHRONIZED_FROM CARRIES_IDENTIFIER",
    "Membership": "MEMBER_OF",
    "Scope": "CONTAINS SCOPED_TO",
    "Ownership": "OWNS",
    "Authorization": (
        "HAS_GRANT GRANTED_PERMISSION REQUESTS_PERMISSION GRANTS_PERMISSION GRANTS_ROLE "
        "AUTHORIZED_BY PERMISSION_DEFINED_BY TARGETS HAS_POLICY APPLIES_POLICY_TO "
        "RESTRICTED_BY DENIES_AT TRUSTS DELEGATION_CONFIGURED"
    ),
    "Dependency": "HAS_CREDENTIAL RUNS_AS ENCRYPTED_BY PUBLISHED_BY",
    "Observation": "OBSERVED_IN HAS_FINDING",
}
FAMILY = {kind: family for family, kinds in FAMILIES.items() for kind in kinds.split()}
ACCESS_LABELS = {
    "CAN_ACT_AS": ("Can act as", "Can be assumed by"),
    "CAN_MANAGE_ACCESS": ("Can manage access to", "Access managed by"),
    "CAN_MANAGE_CREDENTIALS": ("Can manage credentials for", "Credentials managed by"),
    "CAN_ADMINISTER": ("Can administer", "Administered by"),
    "CAN_USE_SIGNING_KEY": ("Can sign with", "Can be used to sign by"),
    "CAN_WRITE": ("Can write", "Writable by"),
    "CAN_READ": ("Can read", "Readable by"),
    "CAN_DISCOVER": ("Can discover", "Discoverable by"),
    "CAN_USE": ("Can use", "Usable by"),
    "CAN_EXECUTE": ("Can execute", "Executable by"),
}
REVERSE = {"OWNED_BY", "GRANTS_TO", "OBSERVED", "APPLIES_POLICY_TO", "ALLOWS_PRINCIPAL"}


@dataclass(frozen=True)
class Filters:
    family: str = ""
    relationship_kind: str = ""
    exclude_kind: str = ""
    exclude_native: str = ""
    certainty: str = ""
    native_kind: str = ""
    scope: str = ""

    def accepts(self, kind, native="", certainty=""):
        family = FAMILY.get(kind)
        included = family == "Control" and self.family in ("Read", "Write")
        return (
            (not self.family or family == self.family or included)
            and (not self.relationship_kind or kind == self.relationship_kind)
            and kind != self.exclude_kind
            and (not self.exclude_native or native != self.exclude_native)
            and (not self.certainty or certainty == self.certainty)
            and (not self.native_kind or native == self.native_kind)
        )


class Catalog:
    def __init__(self, platforms):
        self.mappings = {}
        self.providers = {}
        self.names = {}
        self.variants = {}
        for platform in platforms:
            producer = platform.platform_type
            if not re.fullmatch("[a-z][a-z_0-9]*", producer) or producer in self.names:
                raise ValueError(f"Invalid or duplicate producer {producer}")
            self.names[producer] = getattr(platform, "display_name", producer)
            for native, variant in getattr(platform, "relationship_variants", {}).items():
                prop, values, default, alternative, shared = variant
                if (
                    native not in platform.relationships
                    or shared not in FAMILY
                    or not values
                    or not all(re.fullmatch("[a-z][a-z_0-9]*", v) for v in (prop, default, alternative))
                ):
                    raise ValueError(f"Invalid variant {producer}.{native}")
                self.variants[producer, native] = variant
            for native, kind in platform.relationships.items():
                if kind not in FAMILY or not re.fullmatch("[A-Z][A-Z_0-9]*", native):
                    raise ValueError(f"Unknown relationship {producer}.{native} → {kind}")
                registered = self.mappings.setdefault(native, {})
                labels = set(platform.relationship_labels)
                if producer in registered or any(labels & existing[0] for existing in registered.values()):
                    raise ValueError(f"Ambiguous relationship {producer}.{native}")
                registered[producer] = (labels, kind)
            if platform.reach_provider:
                provider = import_module(platform.reach_provider)
                for capability, kind in provider.CAPABILITIES.items():
                    if kind not in ACCESS_LABELS or not re.fullmatch("[a-z][a-z_0-9]*", capability):
                        raise ValueError(f"Invalid capability {producer}.{capability}")
                self.providers[producer] = provider

    def select(self, relation, labels, filters):
        """Return the matching metadata and any property test needed before grouping."""
        base = self.describe(relation, labels)
        if not base:
            if any(
                (filters.family, filters.relationship_kind, filters.native_kind, filters.certainty, filters.scope)
            ):
                return None, None
            return {}, None
        if filters.scope:
            return None, None

        def accepts(meta):
            return filters.accepts(meta["relationship_kind"], meta["native_kind"])

        producer = base["native_kind"].split(".")[0]
        if variant := self.variants.get((producer, relation)):
            prop, values, *_ = variant
            other = self.describe(relation, labels, {prop: values[0]})
            if accepts(base) != accepts(other):
                return (other if accepts(other) else base), {
                    "relation": relation,
                    "prop": prop,
                    "values": list(values),
                    "matches": accepts(other),
                }
            if accepts(base):
                meta = {"family": base["family"], "native_kinds": [base["native_kind"], other["native_kind"]]}
                if other["relationship_kind"] == base["relationship_kind"]:
                    meta["relationship_kind"] = base["relationship_kind"]
                return meta, None
        return (base if accepts(base) else None), None

    def describe(self, relation, labels=(), props=None):
        if relation in ACCESS_LABELS:
            return {"family": FAMILY[relation], "relationship_kind": relation}
        candidates = self.mappings.get(relation, {})
        props = props or {}
        for producer, (native_labels, kind) in candidates.items():
            if len(candidates) > 1 and not native_labels.intersection(labels):
                continue
            mechanism = relation.lower()
            if variant := self.variants.get((producer, relation)):
                prop, values, mechanism, alternative, shared = variant
                if props.get(prop) in values:
                    mechanism, kind = alternative, shared
            return {"family": FAMILY[kind], "relationship_kind": kind, "native_kind": f"{producer}.{mechanism}"}
        return {}


@lru_cache(maxsize=1)
def catalog():
    from app.integrations.registry import all_platforms

    return Catalog(all_platforms)
