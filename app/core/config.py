from typing import Literal, Optional

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    APP_NAME: str = "Unhiro"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = False
    APP_ENVIRONMENT: str = "production"
    AUTH_MODE: str = "protected"
    UNHIRO_ADMIN_PASSWORD: Optional[str] = None
    UNHIRO_ADMIN_PASSWORD_FILE: Optional[str] = None
    UNHIRO_AUTH_ENTRA_TENANT_ID: str = ""
    UNHIRO_AUTH_ENTRA_CLIENT_ID: str = ""
    UNHIRO_AUTH_ENTRA_CLIENT_SECRET: str = ""
    # Text of the single sign-on button, e.g. the name your organisation uses for it.
    UNHIRO_AUTH_ENTRA_LABEL: str = "Sign in with Microsoft"
    # Send visitors straight to single sign-on; ?local_logon=true still shows the form.
    UNHIRO_AUTH_ENTRA_DEFAULT: bool = False
    ENTRA_CLI_ID: str = ""
    ENTRA_ROLES: dict[str,list[str]] = {"Unhiro.Admin":["admin"],"Unhiro.Reader":["readonly"]}
    PUBLIC_ORIGIN: str = "https://localhost"
    # Return full exception text from query endpoints (Workbench, rule test).
    # Off: Neo4j client errors show code + first line; anything else a request id.
    UNHIRO_DETAILED_ERRORS: bool = False

    # Azure/EntraID
    AZURE_TENANT_ID: Optional[str] = None
    AZURE_CLIENT_ID: Optional[str] = None
    AZURE_CLIENT_SECRET: Optional[str] = None

    # Postgres
    POSTGRES_HOST: str = "postgres"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "unhiro_user"
    POSTGRES_PASSWORD: str = "unhiro_password"
    POSTGRES_DB: str = "unhiro_db"

    # Neo4j
    NEO4J_URI: str = "bolt://neo4j:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "neo4j_password"
    NEO4J_DATABASE: str = "neo4j"

    # Redis
    REDIS_URL: str = "redis://redis:6379/0"

    UNHIRO_ASKAI_CONNECTION_TYPES: list[Literal["gateway", "direct"]] = Field(
        default=["gateway", "direct"], min_length=1
    )
    # Operator-controlled Anthropic-compatible endpoint, including its API prefix.
    UNHIRO_ANTHROPIC_GATEWAY_URL: Optional[str] = None

    # Encryption
    ENCRYPTION_KEY: Optional[str] = None  # For encrypting platform credentials

    # API
    API_PREFIX: str = "/api/v1"

    # Scan Configuration
    SCAN_MAX_CONCURRENT_APPS: int = 10  # Max parallel app processing
    SCAN_MAX_CONCURRENT_REQUESTS: int = 5  # Max parallel API requests
    SCAN_PAGE_SIZE: int = 999  # Microsoft Graph max page size

    # How long a worker that stopped responding stays listed as offline
    WORKER_OFFLINE_RETENTION_MINUTES: int = 60
    # Tasks a worker runs at once when it starts (Celery's default: one per CPU). The Workers
    # page can change it for the worker's group; that setting wins and survives replacement.
    UNHIRO_WORKER_CONCURRENCY: Optional[int] = Field(None, ge=1, le=32)
    # Workers started alike (a deployment) share one group, and so the parallelism set for it.
    UNHIRO_WORKER_GROUP: str = Field("default", min_length=1, max_length=255, pattern=r"^[^@]+$")

    # Platform feature flags
    SHOW_SYSTEM_DATA: bool = True

    @property
    def postgres_url(self) -> str:
        """Get Postgres connection URL."""
        return (
            f"postgresql://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    class Config:
        env_file = ".env"
        case_sensitive = True
        extra = "ignore"  # Ignore extra environment variables


settings = Settings()
