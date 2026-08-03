"""Control plane (:8001). Full auth/team/governance/policy CRUD lands in M8.

M1 stub: just enough that `llmshield-portal` runs and `/health` responds,
so the two-plane shape from 02-ARCHITECTURE.md §1 exists from the start.
"""

from __future__ import annotations

import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from llmshield.control.store import JSONStore

app = FastAPI(title="LLMShield Portal")

_cors_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins or ["*"],
    allow_origin_regex=os.environ.get("CORS_ORIGIN_REGEX"),
    allow_credentials=bool(_cors_origins),
    allow_methods=["*"],
    allow_headers=["*"],
)

_store = JSONStore(os.environ.get("LLMSHIELD_STORE", "./llmshield_store.json"))


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "teams": len(_store.list_teams())}
