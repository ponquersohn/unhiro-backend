from typing import Any, Dict, Optional

from app.models.graph.base import get_base_properties, get_platform_properties
from app.models.graph.node import GraphNode, GraphNodeData


class EntraIDNode(GraphNode):
    """
    Base class for all Azure Entra ID Neo4j nodes.

    Subclasses declare:
        label = "AppRegistration"
        merge_keys = ("app_id", "source_platform_id")

    and call cls._build_node_data() from their factory classmethods.
    """

    @classmethod
    def _build_node_data(
        cls,
        properties: Dict[str, Any],
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
        existing_node: Optional[Dict[str, Any]] = None,
    ) -> GraphNodeData:
        all_props = {
            **properties,
            **get_base_properties(existing_node),
            **get_platform_properties(platform_id, platform_name, platform_type, tenant_id),
        }
        return GraphNodeData(
            label=cls.label,
            merge_keys=cls.merge_keys,
            properties=all_props,
            mixin_labels=cls.mixin_labels,
        )
