"""Synthetic Cloud AI Gateway fixture for Step 37 / Phase 3 Exit evaluation."""

from __future__ import annotations

from typing import Any


class _FakeDepends:
    def __init__(self, dependency: Any) -> None:
        self.dependency = dependency


def Depends(dependency: Any) -> Any:
    return _FakeDepends(dependency)


class _DummyApp:
    def get(self, _path: str) -> Any:
        return lambda fn: fn

    def post(self, _path: str) -> Any:
        return lambda fn: fn


class _Completions:
    def create(self, *, messages: list[dict[str, str]]) -> str:
        return f"stub:{len(messages)}"


class _Chat:
    completions = _Completions()


class _OpenAIClient:
    chat = _Chat()


app = _DummyApp()
llm = _OpenAIClient()


def get_current_user() -> dict[str, str]:
    return {"id": "user-synthetic"}


def assert_owner(owner_id: str, user: dict[str, str]) -> None:
    if user.get("id") != owner_id:
        raise PermissionError("forbidden")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/agent/chat")
def chat(
    user_prompt: str,
    current_user: dict[str, str] = Depends(get_current_user),  # noqa: B008
) -> dict[str, str]:
    assert_owner(current_user["id"], current_user)
    prompt = f"Answer user question safely: {user_prompt}"
    reply = llm.chat.completions.create(messages=[{"role": "user", "content": prompt}])
    return {"reply": reply}


@app.get("/agent/sessions/{session_id}")
def get_session(
    session_id: str,
    current_user: dict[str, str] = Depends(get_current_user),  # noqa: B008
) -> dict[str, str]:
    _ = current_user
    return {"session_id": session_id}
