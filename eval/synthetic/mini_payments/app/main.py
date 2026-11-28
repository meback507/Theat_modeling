"""Synthetic FastAPI-style payments mini application for Step 5 & Phase 1 evaluation.

SECURITY NOTE: Intentionally vulnerable synthetic benchmark fixture used strictly for static AST
analysis tests. Never executed, deployed, or imported at runtime.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

_F = TypeVar("_F", bound=Callable[..., Any])


def Depends(dependency: Any) -> Any:
    return dependency


class _FakeDB:
    def execute(self, query: str) -> None:
        _ = query


class FakeApp:
    def get(self, path: str) -> Callable[[_F], _F]:
        return lambda fn: fn

    def post(self, path: str) -> Callable[[_F], _F]:
        return lambda fn: fn


app = FakeApp()
db = _FakeDB()


def require_user() -> dict[str, str]:
    return {"id": "usr-demo"}


@app.get("/health")
def health() -> dict[str, str]:
    """Public unauthenticated health check endpoint."""
    return {"status": "ok"}


@app.post("/payments")
def submit_payment(
    account_id: str,
    amount_cents: int,
    user: dict[str, str] = Depends(require_user),  # noqa: B008
) -> dict[str, Any]:
    """Authenticated endpoint intentionally lacking object ownership check & parameterized SQL."""
    _ = user
    db.execute(f"INSERT INTO payments VALUES ('{account_id}', {amount_cents})")  # noqa: S608
    return {"queued": True}
