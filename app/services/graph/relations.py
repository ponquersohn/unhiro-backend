"""Relation registry for the graph explorer.

Every Neo4j relationship type the explorer can traverse is described here once:
which side of the anchor its far end lands on (``access`` = what the anchor can
do, drawn to the right; ``exposure`` = who controls, inherits or acts as the
anchor, drawn to the left), the sentence an edge reads as (start → end), and the
bucket label shown from either end.

Access edges come from the registered providers. Explicit family filters can
reveal the underlying scope, grant and ownership relationships.
"""

from dataclasses import dataclass
from .catalog import ACCESS_LABELS, REVERSE, catalog
from typing import Optional

from app.integrations.entraid.services.entity_details import RELATION_LABELS

ACCESS, EXPOSURE = "access", "exposure"

# Derived relation; never stored in Neo4j.
CONTROLS = "CONTROLS"

# Never drawn: bookkeeping, generic scoping, or superseded by CONTROLS.
HIDDEN = {
    "ADO_PREVIOUS", "CONTAINS", "HAS_FINDING", "OBSERVED", "AZURE_ACCESS", "GRANTS_TO", "OWNED_BY",
}

# The identity card (Persona + accounts + registration) is drawn as one compound
# node; these relations are its internal structure.
COMPOSITION = {"HAS_IDENTITY", "HAS_REGISTRATION", "REALIZES"}

# Edge sentence, reading start → end.
SENTENCES = {
    "HAS_IDENTITY": "account",
    "HAS_REGISTRATION": "registration",
    "REALIZES": "instance of",
    "HAS_CREDENTIAL": "signs in with",
    "REQUESTS_PERMISSION": "requests",
    "GRANTED_APP_ROLE": "granted",
    "GRANTED_SCOPE": "granted delegated",
    "HAS_DELEGATED_GRANT": "has consent",
    "FOR_USER": "on behalf of",
    "GRANTS_SCOPE": "grants scope",
    "TO_RESOURCE": "to API",
    "HAS_DIRECTORY_ROLE": "has role",
    "DEFINED_BY": "defined by",
    "MEMBER_OF": "member of",
    "HAS_AZURE_ASSIGNMENT": "assigned",
    "GRANTS_ROLE": "grants role",
    "AT_SCOPE": "at scope",
    "USES_MANAGED_IDENTITY": "runs as",
    "HAS_ACCESS_POLICY": "access policy",
    "HAS_AD_RIGHT": "has rights on",
    "HAS_INHERITABLE_AD_RIGHT": "has rights below",
    "APPLIES_POLICY_TO": "applies to",
    "TRUSTS": "trusts",
    "ALLOWED_TO_DELEGATE": "can delegate to",
    "ALLOWED_TO_ACT": "can act on",
    "CAN_READ_PASSWORD": "can read password of",
    "HAS_SID_HISTORY": "also acts as",
    "PUBLISHED_BY": "issued by",
    "HAS_POLICY": "has policy",
    "HAS_PERMISSIONS_BOUNDARY": "limited by",
    "TRUSTS_PRINCIPAL": "can be used by",
    "ALLOWS_PRINCIPAL": "lets in",
    "ENCRYPTED_BY": "encrypted by",
    CONTROLS: "controls",
    **{kind: labels[0].lower() for kind, labels in ACCESS_LABELS.items()},
}

# Bucket labels (from the start node, from the end node) beyond RELATION_LABELS.
EXTRA_LABELS = {
    CONTROLS: ("Controls", "Controlled by"),
    **ACCESS_LABELS,
    "HAS_AZURE_ASSIGNMENT": ("Azure role assignments", "Assigned principals"),
    "GRANTS_ROLE": ("Role definition", "Assignments"),
    "AT_SCOPE": ("Scope", "Assignments at scope"),
    "USES_MANAGED_IDENTITY": ("Managed identities", "Used by resources"),
    "HAS_ACCESS_POLICY": ("Access policies", "Policy holders"),
}

# (relation, outgoing) → side, where the default is outgoing → access,
# incoming → exposure.
SIDE_OVERRIDES = {
    ("HAS_CREDENTIAL", True): EXPOSURE,   # credentials are ways in
    ("HAS_CREDENTIAL", False): ACCESS,
    ("TRUSTS_PRINCIPAL", True): EXPOSURE,   # who may become the role
    ("TRUSTS_PRINCIPAL", False): ACCESS,
    ("ALLOWS_PRINCIPAL", True): EXPOSURE,   # whom the resource's own policy lets in
    ("ALLOWS_PRINCIPAL", False): ACCESS,
    ("DEFINED_BY", False): ACCESS,        # an API's exposed permissions
}

# Relations whose targets are grouped by a property instead of by kind.
GROUP_PROPERTY = {
    "REQUESTS_PERMISSION": "api_name",
    "GRANTED_APP_ROLE": "api_name",
    "GRANTED_SCOPE": "api_name",
}


@dataclass(frozen=True)
class RelationView:
    relation: str
    outgoing: bool
    side: str
    label: str     # bucket label from the anchor, e.g. "Members"
    sentence: str  # edge sentence, start → end


def visible_relation(relation: str) -> bool:
    return relation not in HIDDEN and relation not in COMPOSITION


def side(relation: str, outgoing: bool) -> str:
    return SIDE_OVERRIDES.get((relation, outgoing), ACCESS if outgoing ^ (relation in REVERSE) else EXPOSURE)


def sentence(relation: str) -> str:
    kind = catalog().describe(relation).get("relationship_kind")
    return SENTENCES.get(relation, SENTENCES.get(kind, relation.replace("_", " ").lower()))


def label(relation: str, outgoing: bool) -> str:
    labels: Optional[tuple] = EXTRA_LABELS.get(relation) or RELATION_LABELS.get(relation)
    if not labels:
        shared = catalog().describe(relation).get("relationship_kind")
        labels = EXTRA_LABELS.get(shared) or RELATION_LABELS.get(shared)
    if not labels:
        text = relation.replace("_", " ").capitalize()
        return text if outgoing else f"{text} (incoming)"
    return labels[0 if outgoing else 1]


def view(relation: str, outgoing: bool) -> RelationView:
    return RelationView(relation, outgoing, side(relation, outgoing), label(relation, outgoing), sentence(relation))
