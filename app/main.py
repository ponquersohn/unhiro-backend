"""
Main FastAPI application entry point.
"""

import logging
from contextlib import asynccontextmanager

from app.api.v1 import ai, reach, reports, dashboard, graph, health, identities, live_details, workbench
from app.api.v1 import permission_risk as permission_risk_api
from app.api.v1 import risk as risk_api
from app.api.v1 import tags as tags_api
from app.api.v1.settings import credentials as settings_credentials
from app.api.v1.settings import executions as settings_executions
from app.api.v1.settings import platforms as settings_platforms
from app.api.v1.settings import tasks as settings_tasks
from app.api.v1.settings import workers as settings_workers
from app.core.config import settings
from app.security import service, oidc, gate, operations
from app.db.neo4j import neo4j_conn
from app.db.postgres import verify_postgres_connectivity
from app.integrations.registry import PlatformRegistry

# Import models to register them with SQLAlchemy Base
# This must be imported before init_db() is called
from app.models.db.audit import AuditLog  # noqa
from app.models.db.credential import Credential  # noqa
from app.models.db.platform import Platform  # noqa
from app.models.db.savedquery import SavedQuery  # noqa
from app.models.db.task import Task  # noqa
from app.models.db.task_execution import TaskExecution  # noqa
from app.models.db.task_execution_log import TaskExecutionLog  # noqa
from app.models.db.risk_evaluation_run import RiskEvaluationRun  # noqa
from app.models.db.rule_definition import RuleDefinition  # noqa
from app.models.db.worker import Worker  # noqa
from app.services.task_service import TaskService  # noqa

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Configure logging
logging.basicConfig(
    level=logging.INFO if not settings.DEBUG else logging.DEBUG,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager for startup and shutdown events.
    """
    # Startup
    logger.info("Starting up application")

    # Verify Postgres connectivity
    logger.info("Verifying Postgres connectivity")
    verify_postgres_connectivity()
    gate.validate(app)
    service.password(bootstrap=True)
    operations.install("api")

    # Connect to Neo4j
    logger.info("Connecting to Neo4j")
    neo4j_conn.connect()

    # Initialize Neo4j constraints
    logger.info("Initializing Neo4j constraints")
    neo4j_conn.init_constraints()

    # Validate connector registrations before serving any graph queries.
    from app.services.graph.catalog import catalog

    catalog()

    # Build the principal reports once in the background when the API starts.
    import threading

    threading.Thread(target=reports.access_models, name="access-reports-warmup", daemon=True).start()

    logger.info("Application startup complete")

    yield

    # Shutdown
    logger.info("Shutting down application")
    neo4j_conn.close()
    logger.info("Application shutdown complete")


# Create FastAPI app
app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION, lifespan=lifespan)

app.middleware("http")(gate.gate)
app.include_router(service.router, prefix=settings.API_PREFIX)
# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.PUBLIC_ORIGIN],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(ai.router, prefix=settings.API_PREFIX, tags=["AskAI"])
app.include_router(health.router, prefix=settings.API_PREFIX, tags=["Health"])
app.include_router(settings_credentials.router, prefix=settings.API_PREFIX, tags=["Credentials Management"])
app.include_router(settings_platforms.router, prefix=settings.API_PREFIX, tags=["Platforms"])
app.include_router(settings_tasks.router, prefix=settings.API_PREFIX, tags=["Task Management"])
app.include_router(settings_executions.router, prefix=settings.API_PREFIX, tags=["Task Runs"])
app.include_router(settings_workers.router, prefix=settings.API_PREFIX, tags=["Workers"])
app.include_router(risk_api.router, prefix=settings.API_PREFIX, tags=["Risk Engine"])
app.include_router(permission_risk_api.router, prefix=settings.API_PREFIX, tags=["Permission Risk"])
app.include_router(tags_api.router, prefix=settings.API_PREFIX, tags=["Tags"])

# Cross-platform identity browser (read-only)
app.include_router(identities.router, prefix=f"{settings.API_PREFIX}/identities", tags=["Identities"])
app.include_router(reach.router, prefix=settings.API_PREFIX, tags=["Reach"])
app.include_router(reports.router, prefix=f"{settings.API_PREFIX}/reports", tags=["Reports"])
app.include_router(live_details.router, prefix=settings.API_PREFIX, tags=["Live details"])

# Graph neighborhood for the identity visualizer (read-only)
app.include_router(graph.router, prefix=f"{settings.API_PREFIX}/graph", tags=["Graph"])

# Homepage aggregates (read-only)
app.include_router(dashboard.router, prefix=settings.API_PREFIX, tags=["Dashboard"])

# Workbench endpoints
app.include_router(workbench.router, prefix=f"{settings.API_PREFIX}/workbench", tags=["Workbench"])

# Task execution management and scheduled task endpoints
# app.include_router(settings_scheduled_tasks.router, prefix=settings.API_PREFIX, tags=["Scheduled Tasks"])

# register platform-specific routes
for platform_type, platform_def in PlatformRegistry().iterate_platforms():
    platform_def.register_routes(app)


@app.get("/")
def root():
    """Root endpoint."""
    return {"app": settings.APP_NAME, "version": settings.APP_VERSION, "docs": "/docs"}
