"""FastAPI server for the Windows CRUD AI Agent with approval workflow."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

load_dotenv()

import agent  # noqa: E402

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

app = FastAPI(
    title="Windows CRUD AI Agent",
    description="Sandboxed Windows file/system CRUD agent with human-in-the-loop approvals.",
    version="1.0.0",
)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


class ApprovalRequest(BaseModel):
    action_id: str = Field(min_length=1, max_length=100)
    approved: bool


def verify_auth(authorization: str | None = Header(default=None)) -> None:
    expected = os.getenv("AGENT_AUTH_TOKEN", "").strip()
    if not expected:
        return
    if not authorization or authorization != f"Bearer {expected}":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing Bearer token.",
        )


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    html_path = TEMPLATES_DIR / "index.html"
    return HTMLResponse(html_path.read_text(encoding="utf-8"))


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/chat", dependencies=[Depends(verify_auth)])
def chat(payload: ChatRequest) -> dict[str, Any]:
    return agent.handle_chat(payload.message)


@app.post("/approve", dependencies=[Depends(verify_auth)])
def approve(payload: ApprovalRequest) -> dict[str, Any]:
    return agent.handle_approval(payload.action_id, payload.approved)


@app.get("/logs", dependencies=[Depends(verify_auth)])
def logs(limit: int = 50) -> dict[str, Any]:
    return {"logs": agent.get_audit_logs(limit=limit)}
