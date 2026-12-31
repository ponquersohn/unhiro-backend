"""AskAI configuration and authenticated chat."""
import json
import logging
from typing import Annotated, Literal
from uuid import uuid4

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.db.postgres import SessionLocal, get_db
from app.integrations.anthropic import connection
from app.integrations.anthropic.chat import reply
from app.models.db.ai_feature import AIFeature
from app.models.db.platform import Platform
from app.security.service import audit, limit

logger = logging.getLogger(__name__)
router = APIRouter()
CHAT = "chat"


class Assignment(BaseModel):
    platform_id: int = Field(gt=0)
    model_id: str = Field(min_length=1, max_length=200)


class AskAIConnection(BaseModel, extra="forbid"):
    provider: Literal["anthropic"]
    connection_type: Literal["gateway", "direct"]
    credential_id: int = Field(gt=0)


class AskAIAssignment(AskAIConnection):
    model_id: str = Field(min_length=1, max_length=200)


class Message(BaseModel):
    role: Literal["user", "assistant"]
    text: str = Field(min_length=1, max_length=8000)


class GraphSeed(BaseModel):
    kind: str = Field(min_length=1, max_length=80)
    id: str = Field(min_length=1, max_length=200)
    platform_id: int | None = Field(default=None, gt=0)


class EntraOverview(BaseModel):
    scope: Literal["all_sources", "selected_source"]
    app_registrations: int = Field(ge=0)
    ownerless_apps: int = Field(ge=0)
    service_principals: int = Field(ge=0)
    users: int = Field(ge=0)
    groups: int = Field(ge=0)
    credentials: int = Field(ge=0)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    history: list[Message] = Field(default_factory=list, max_length=8)
    page: str = Field(max_length=100)
    graph: GraphSeed | None = None
    entra_overview: EntraOverview | None = None


def configured_connection(db: Session, platform_id: int) -> connection.AnthropicConnection:
    try:
        return connection.resolve(db, platform_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


def available_models(db: Session, platform_id: int) -> list[dict[str, str]]:
    return fetch_models(configured_connection(db, platform_id))


def fetch_models(provider: connection.AnthropicConnection) -> list[dict[str, str]]:
    service = "The gateway" if provider.use_gateway else "Anthropic"
    try:
        return connection.list_models(provider)
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (401, 403):
            raise HTTPException(400, f"{service} rejected this credential") from None
        raise HTTPException(502, f"{service} could not provide a model list") from None


@router.get("/settings/askai")
def askai_settings(db: Annotated[Session, Depends(get_db)]):
    types = list(dict.fromkeys(settings.UNHIRO_ASKAI_CONNECTION_TYPES))
    gateway = None
    if "gateway" in types:
        try:
            gateway = connection.gateway_url()
        except ValueError:
            types.remove("gateway")

    saved = db.get(AIFeature, CHAT)
    active = None
    if saved:
        platform = db.get(Platform, saved.platform_id)
        if platform and platform.platform_type == "anthropic" and platform.enabled:
            active = AskAIAssignment(
                provider="anthropic",
                connection_type=connection.connection_type(platform),
                credential_id=platform.config["credential_id"],
                model_id=saved.model_id,
            )
    return {
        "connection_types": types,
        "gateway_url": gateway,
        "assignment": active,
        "configured": saved is not None,
    }


@router.post("/settings/askai/models")
def discover_models(body: AskAIConnection, db: Annotated[Session, Depends(get_db)]):
    try:
        provider = connection.from_credential(db, body.credential_id, body.connection_type)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return fetch_models(provider)


def save_assignment(db: Session, body: Assignment):
    values = body.model_dump()
    stmt = insert(AIFeature).values(feature=CHAT, **values)
    db.execute(stmt.on_conflict_do_update(index_elements=[AIFeature.feature], set_=values))
    db.commit()


@router.put("/settings/askai", response_model=AskAIAssignment)
def save_askai(body: AskAIAssignment, db: Annotated[Session, Depends(get_db)]):
    if not any(model["id"] == body.model_id for model in discover_models(body, db)):
        raise HTTPException(400, "Choose an available Anthropic model")

    # Preserve the current record and reuse previous connections after disable.
    current = db.get(AIFeature, CHAT)
    candidates = db.query(Platform).filter_by(platform_type="anthropic", enabled=True)
    if current:
        candidates = candidates.order_by((Platform.id == current.platform_id).desc())
    platform = next((
        p for p in candidates
        if p.config.get("credential_id") == body.credential_id
        and connection.connection_type(p) == body.connection_type
    ), None)
    if platform is None:
        platform = Platform(
            name=f"askai-{uuid4().hex}",
            display_name="AskAI · Anthropic",
            platform_type="anthropic",
            config={"credential_id": body.credential_id, "use_gateway": body.connection_type == "gateway"},
        )
        db.add(platform)
        db.flush()
    save_assignment(db, Assignment(platform_id=platform.id, model_id=body.model_id))
    return body


@router.get("/settings/ai-models/{platform_id}")
def models(platform_id: int, db: Annotated[Session, Depends(get_db)]):
    return available_models(db, platform_id)


@router.get("/settings/ai-features/chat", response_model=Assignment | None)
def assignment(db: Annotated[Session, Depends(get_db)]):
    saved = db.get(AIFeature, CHAT)
    return Assignment(platform_id=saved.platform_id, model_id=saved.model_id) if saved else None


@router.put("/settings/ai-features/chat", response_model=Assignment)
def assign(body: Assignment, request: Request, db: Annotated[Session, Depends(get_db)]):
    current = db.get(AIFeature, CHAT)
    if current and current.platform_id == body.platform_id and current.model_id == body.model_id:
        configured_connection(db, body.platform_id)
        return body
    if "credentials.manage" not in request.state.user["capabilities"]:
        raise HTTPException(403)
    if not any(model["id"] == body.model_id for model in available_models(db, body.platform_id)):
        raise HTTPException(400, "Choose an available Anthropic model")
    save_assignment(db, body)
    return body


@router.delete("/settings/askai", status_code=204)
@router.delete("/settings/ai-features/chat", status_code=204)
def disable(db: Annotated[Session, Depends(get_db)]):
    saved = db.get(AIFeature, CHAT)
    if saved:
        db.delete(saved)
        db.commit()
    return Response(status_code=204)


def load_chat(request: Request) -> tuple[connection.AnthropicConnection, str, set[str]]:
    user = request.state.user
    limit(f"askai:{user['id']}", 10)
    with SessionLocal() as db:
        saved = db.get(AIFeature, CHAT)
        if saved is None:
            raise HTTPException(409, "AskAI needs a model assigned in Settings → AskAI")
        return configured_connection(db, saved.platform_id), saved.model_id, set(user["capabilities"])


@router.post("/ai/chat")
async def chat(body: ChatRequest, config: Annotated[tuple[connection.AnthropicConnection, str, set[str]], Depends(load_chat)]):
    provider, model, capabilities = config

    async def events():
        graph = body.graph.model_dump() if body.graph and "graph.explore" in capabilities else None
        prompt = body.model_dump(exclude={"graph", "entra_overview"})
        if body.entra_overview and {"inventory.view", "entraid.inventory.view"} <= capabilities:
            prompt["entra_overview"] = body.entra_overview.model_dump()
        async for event in reply(
            provider, model, prompt, graph,
            can_add_identity={"identities.view", "graph.explore"} <= capabilities,
            can_open_workbench={"workbench.execute", "workbench.queries.view"} <= capabilities,
        ):
            if event["type"] == "error":
                # The response already started as 200, so the request itself is audited as a success.
                try:
                    await run_in_threadpool(audit, "AskAI answer", "failure", "ai.chat", event.pop("reason"))
                except Exception:
                    logger.exception("Could not audit an AskAI failure")
            yield json.dumps(event) + "\n"

    return StreamingResponse(
        events(),
        media_type="application/x-ndjson",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"},
    )
