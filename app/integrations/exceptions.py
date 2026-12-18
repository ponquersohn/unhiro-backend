"""
Platform-specific exceptions.
"""


class PlatformError(Exception):
    """Base exception for platform errors."""


class PlatformNotFoundError(PlatformError):
    """Raised when a platform is not found in the registry."""


class PlatformValidationError(PlatformError):
    """Raised when platform config or credentials fail validation."""


class PlatformConnectionError(PlatformError):
    """Raised when connection test fails."""


class PlatformNotSupportedError(PlatformError):
    """Raised when a platform type is not supported."""
