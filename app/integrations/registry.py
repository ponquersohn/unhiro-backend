"""
Integration registry - central wiring for all integrations.
No auto-discovery. Explicit registration only.
"""

import logging
from typing import Dict, Optional

from app.integrations.base import PlatformDefinition
from app.integrations.entraid.definition import EntraIdDefinition
from app.integrations.system.definition import SystemDefinition

logger = logging.getLogger(__name__)

from app.integrations.active_directory.definition import ActiveDirectoryDefinition
from app.integrations.aws.definition import AWSDefinition
from app.integrations.azure_devops.definition import DevOpsDefinition
from app.integrations.azure.definition import AzureDefinition
from app.integrations.cyera.definition import CyeraDefinition

from app.integrations.anthropic.definition import AnthropicDefinition

all_platforms = [SystemDefinition, EntraIdDefinition, AzureDefinition, DevOpsDefinition, AWSDefinition, CyeraDefinition, ActiveDirectoryDefinition, AnthropicDefinition]


class PlatformRegistry:
    """
    Central registry for all integrations.
    Maintains explicit definitions of all supported integrations.
    """

    _platforms = None

    def __init__(self):
        if not self._platforms:
            self._platforms: Dict[str, PlatformDefinition] = {}
            for platform in all_platforms:
                logger.info(f"Registering platform: {platform.platform_type}")
                self._platforms[platform.platform_type] = platform

    def get_platform(self, platform_type: str) -> Optional[PlatformDefinition]:
        """
        Get complete platform definition.

        Args:
            platform_type: Platform type identifier

        Returns:
            PlatformDefinition or None if not found
        """
        return self._platforms.get(platform_type)

    def list_platforms(self) -> list:
        """
        List all registered platforms.

        Returns:
            List of PlatformDefinition instances
        """
        return list(self._platforms.values())

    def get_platforms(self) -> list:
        """
        Get list of all registered platform types.

        Returns:
            List of platform type strings
        """
        return list(self._platforms.keys())

    # lets make it easier to list all platforms by making the class iterable
    def iterate_platforms(self):
        """
        Iterate over all registered platforms.

        Yields:
            Tuples of (platform_type, PlatformDefinition)
        """
        for platform_name, platform_definition in self._platforms.items():
            yield (platform_name, platform_definition)

    def get_task_by_name(self, platform_type: str, task_name: str):
        """
        Get platform task by full class path name within a specific platform.

        Args:
            platform_type: Platform type identifier (e.g., 'system', 'entraid')
            task_name: Full task class path (e.g., 'app.integrations.system.tasks.TestTask')

        Returns:
            PlatformTask instance or None if not found
        """
        platform = self.get_platform(platform_type)
        if not platform:
            return None

        for task in platform.available_tasks:
            if task.name == task_name:
                return task

        return None

    def find_task_by_name(self, task_name: str):
        """
        Find platform task by full class path name across all platforms.

        Args:
            task_name: Full task class path (e.g., 'app.integrations.system.tasks.TestTask')

        Returns:
            Tuple of (platform_type, PlatformTask) or (None, None) if not found
        """
        for platform_type, platform_def in self.iterate_platforms():
            for task in platform_def.available_tasks:
                if task.name == task_name:
                    return (platform_type, task)

        return (None, None)


# def get_config(self, platform_type: str) -> Optional[Dict]:
#     """
#     Get platform configuration (capabilities, tasks, renderers).

#     Args:
#         platform_type: Platform type identifier

#     Returns:
#         Configuration dict or None if not found
#     """
#     definition = self.get_integration(platform_type)
#     return definition.config if definition else None
