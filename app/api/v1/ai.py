"""AskAI configuration and authenticated chat."""
import json
from typing import Annotated, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db.postgres import SessionLocal, get_db
from app.integrations.anthropic import connection
from app.integrations.anthropic.chat import reply
from app.models.db.ai_feature import AIFeature
from app.security.service import limit

router = APIRouter()
CHAT = "chat"


class Assignment(BaseModel):
    platform_id: int = Field(gt=0)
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
    provider = configured_connection(db, platform_id)
    try:
        return connection.list_models(provider)
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (401, 403):
            raise HTTPException(400, "Anthropic rejected this API key") from None
        raise HTTPException(502, "Could not load models from Anthropic") from None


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
        return body
    if "credentials.manage" not in request.state.user["capabilities"]:
        raise HTTPException(403)
    if not any(model["id"] == body.model_id for model in available_models(db, body.platform_id)):
        raise HTTPException(400, "Choose an available Anthropic model")
    values = body.model_dump()
    stmt = insert(AIFeature).values(feature=CHAT, **values)
    db.execute(stmt.on_conflict_do_update(index_elements=[AIFeature.feature], set_=values))
    db.commit()
    return body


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
            raise HTTPException(409, "AskAI needs a model assigned in Settings → AI Features")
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
            yield json.dumps(event) + "\n"

    return StreamingResponse(
        events(),
        media_type="application/x-ndjson",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"},
    )
