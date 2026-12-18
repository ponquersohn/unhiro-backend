from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, Tuple


@dataclass
class GraphNodeData:
    """
    Structured output from any GraphNode factory method.

    Carries the label, merge keys, and full properties so callers no longer
    need to manually assemble these three pieces separately.

    `mixin_labels` are cross-cutting secondary labels (e.g. ``Identity``,
    ``Credential``) stamped on the node in addition to its primary `label`.
    """

    label: str
    merge_keys: Tuple[str, ...]
    properties: Dict[str, Any]  # mutable — service layer injects updated timestamps on update path
    mixin_labels: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def composite_key(self) -> Dict[str, Any]:
        return {k: self.properties[k] for k in self.merge_keys if k in self.properties}


class GraphNode:
    """
    Base class for all Neo4j node model classes.

    Subclasses MUST declare:
        label: ClassVar[str]                    — Neo4j label string
        merge_keys: ClassVar[Tuple[str, ...]]   — property names used for MERGE

    Subclasses MAY declare:
        mixin_labels: ClassVar[Tuple[str, ...]] — cross-cutting secondary labels
                                                  (e.g. ``("Identity",)``)

    Missing required declarations surface as AttributeError at GraphNodeData
    construction time.
    """

    label: ClassVar[str]
    merge_keys: ClassVar[Tuple[str, ...]]
    mixin_labels: ClassVar[Tuple[str, ...]] = ()
