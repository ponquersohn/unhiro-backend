from typing import Any, ClassVar, Dict, Tuple

from .base import get_base_properties
from .node import GraphNode, GraphNodeData

NODE_PERSONA = "Persona"
REL_HAS_IDENTITY = "HAS_IDENTITY"

KIND_PERSON = "person"
KIND_WORKLOAD = "workload"


class Persona(GraphNode):
    """
    Platform-agnostic correlation anchor — one node per real-world subject.

    Thin, attribute-light, durable. Its only job is to tie together the
    per-platform `:Identity` accounts that are "the same thing" via
    ``HAS_IDENTITY`` edges. The anchor is **not** browsed directly; its display
    face is derived from its identities/registrations at read time, never
    copied down onto the anchor.

    ``kind = "person"`` — id is the normalized email/UPN; rolls up a human's
    accounts across tenants/platforms.

    ``kind = "workload"`` — id is the workload's ``app_id`` (clientId); rolls up
    the per-tenant `EntraIDServicePrincipal` identities and the
    `EntraIDAppRegistration` definition of one workload.

    NOTE (v1): id is the reliable shared key (email / app_id), not yet a
    synthetic uuid. Match-attribute resolution is a deferred phase.
    """

    label: ClassVar[str] = NODE_PERSONA
    merge_keys: ClassVar[Tuple[str, ...]] = ("id",)

    @classmethod
    def person(cls, identity_key: str) -> GraphNodeData:
        properties = {"id": identity_key, "kind": KIND_PERSON, **get_base_properties()}
        return GraphNodeData(label=cls.label, merge_keys=cls.merge_keys, properties=properties)

    @classmethod
    def workload(cls, app_id: str) -> GraphNodeData:
        """Create / update a workload Persona anchor.

        The anchor is thin — just ``id`` and ``kind``. The AppRegistration
        definition lives in its own ``(:EntraIDAppRegistration)`` node attached
        via ``HAS_REGISTRATION``; service principals attach via ``HAS_IDENTITY``.
        """
        properties = {"id": app_id, "kind": KIND_WORKLOAD, **get_base_properties()}
        return GraphNodeData(label=cls.label, merge_keys=cls.merge_keys, properties=properties)
