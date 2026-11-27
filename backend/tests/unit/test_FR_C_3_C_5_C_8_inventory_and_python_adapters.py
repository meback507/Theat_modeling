"""Step 9 TDD unit tests: inventory, manifest/lockfile parsing, and pure Python adapters.

Requirements: FR-C-3, FR-C-5, FR-C-8, FR-M-2, AGENTS.md Rules 1 & 2.
"""

from __future__ import annotations

import pytest

from tmp.core.model.enums import FactStatus
from tmp.ingestion.code.adapters import run_matching_adapters
from tmp.ingestion.code.adapters.django import DjangoAdapter
from tmp.ingestion.code.adapters.fastapi import FastAPIAdapter
from tmp.ingestion.code.adapters.flask import FlaskAdapter
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.inventory import inventory_repository
from tmp.ingestion.code.models import AdapterExtractionResult


def _assert_all_evidence_resolvable(tree: FileTree, result: AdapterExtractionResult) -> None:
    """Every emitted node/fact must carry valid file:line evidence or unknown+searched."""
    for ep in result.entry_points:
        assert tree.resolve_evidence(ep.evidence.ref, ep.evidence.start_line, ep.evidence.end_line)

    for fact in result.facts:
        if fact.status == FactStatus.UNKNOWN:
            assert fact.searched is not None and len(fact.searched) > 0
        else:
            assert len(fact.evidence) >= 1
        if fact.value is False:
            assert fact.searched is not None and len(fact.searched) > 0
        for ev in fact.evidence:
            assert tree.resolve_evidence(ev.ref, ev.start_line, ev.end_line)


def test_FR_C_3_C_8_inventory_tree_sitter_and_manifest_lockfile_extraction() -> None:
    """FR-C-3, FR-C-8: Inventory languages/frameworks via tree-sitter and parse lockfiles."""
    tree = FileTree.from_dict(
        {
            "pyproject.toml": (
                "[project]\n"
                'name = "payments"\n'
                'dependencies = ["fastapi>=0.115.0", "sqlalchemy==2.0.36"]\n'
            ),
            "requirements.txt": "httpx==0.28.1\ncelery>=5.4.0\n",
            "poetry.lock": ('[[package]]\nname = "pydantic"\nversion = "2.10.0"\n'),
            "uv.lock": ('[[package]]\nname = "uvicorn"\nversion = "0.32.0"\n'),
            "package.json": '{"name": "ui", "dependencies": {"react": "^19.0.0"}}\n',
            "src/app.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/ping')\n"
                "def ping():\n"
                "    return {'ok': True}\n"
            ),
            "src/broken.py": "def incomplete(:\n    pass\n",
        }
    )

    inv = inventory_repository(tree)
    assert inv.languages["python"] == 2
    assert inv.languages["javascript"] == 1
    assert inv.tree_sitter_parsed_files == 2
    assert "src/broken.py" in inv.syntax_error_files
    assert "pyproject.toml" in inv.manifests
    assert "poetry.lock" in inv.manifests
    assert "uv.lock" in inv.manifests

    fw_names = {fw.name for fw in inv.frameworks}
    assert "fastapi" in fw_names
    for fw in inv.frameworks:
        for ev in fw.evidence:
            assert tree.resolve_evidence(ev.ref, ev.start_line, ev.end_line)

    deps_by_key = {(d.ecosystem, d.name): d for d in inv.dependencies}
    assert deps_by_key[("pypi", "fastapi")].pinned is False
    assert deps_by_key[("pypi", "sqlalchemy")].pinned is True
    assert deps_by_key[("pypi", "httpx")].pinned is True
    assert deps_by_key[("pypi", "pydantic")].pinned is True
    assert deps_by_key[("pypi", "uvicorn")].pinned is True
    assert deps_by_key[("npm", "react")].pinned is False
    for dep in inv.dependencies:
        assert tree.resolve_evidence(
            dep.evidence.ref, dep.evidence.start_line, dep.evidence.end_line
        )


def test_FR_C_8_manifests_poetry_pipfile_package_lock_and_malformed_tolerance() -> None:
    """FR-C-8: Parse Poetry, optional deps, Pipfile.lock, package-lock.json safely."""
    tree = FileTree.from_dict(
        {
            "pyproject.toml": (
                "[project]\n"
                'name = "svc"\n'
                "[project.optional-dependencies]\n"
                'dev = ["pytest==9.2.0"]\n'
                "[tool.poetry.dependencies]\n"
                'python = "^3.12"\n'
                'flask = "3.1.0"\n'
            ),
            "Pipfile.lock": (
                '{"default": {"django": {"version": "==5.1.0"}}, '
                '"develop": {"ruff": {"version": "==0.17.0"}}}'
            ),
            "package-lock.json": (
                '{"packages": {"": {"name": "root"}, "node_modules/axios": {"version": "1.7.9"}}}'
            ),
            "requirements-extra.txt": (
                "# comment\n-r base.txt\nboto3>=1.35.0; python_version>='3.11'\n"
            ),
            "bad/pyproject.toml": "[invalid = toml",
            "bad/Pipfile.lock": "{bad json",
            "bad/package.json": "{bad json",
            "bad/package-lock.json": "{bad json",
        }
    )

    inv = inventory_repository(tree)
    deps_by_key = {(d.ecosystem, d.name): d for d in inv.dependencies}
    assert deps_by_key[("pypi", "pytest")].pinned is True
    assert deps_by_key[("pypi", "flask")].pinned is True
    assert deps_by_key[("pypi", "django")].pinned is True
    assert deps_by_key[("pypi", "ruff")].pinned is True
    assert deps_by_key[("pypi", "boto3")].pinned is False
    assert deps_by_key[("npm", "axios")].pinned is True


def test_FR_C_5_fastapi_router_dependencies_api_route_and_authz_guard() -> None:
    """FR-C-5: FastAPI APIRouter prefix/deps, api_route, and BOLA assert_owner detection."""
    tree = FileTree.from_dict(
        {
            "api/v2.py": (
                "from typing import Annotated\n"
                "from fastapi import APIRouter, Depends\n"
                "from fastapi.security import HTTPBearer\n"
                "bearer = HTTPBearer()\n"
                "def require_admin():\n"
                "    return {'role': 'admin'}\n"
                "def assert_owner(item_id: str):\n"
                "    return True\n"
                "router = APIRouter(prefix='/admin', dependencies=[Depends(require_admin)])\n"
                "@router.api_route('/users/{user_id}', methods=['GET', 'DELETE'])\n"
                "def manage_user(user_id: str, token: Annotated[str, Depends(bearer)]):\n"
                "    assert_owner(user_id)\n"
                "    return {'id': user_id}\n"
            ),
        }
    )
    adapter = FastAPIAdapter()
    results = run_matching_adapters(tree, adapters=(adapter,))
    assert len(results) == 1
    res = results[0]
    ep_keys = {ep.stable_key for ep in res.entry_points}
    assert "app.http_endpoint:GET /admin/users/{user_id}" in ep_keys
    assert "app.http_endpoint:DELETE /admin/users/{user_id}" in ep_keys

    facts_by_subj = {(f.subject_stable_key, f.key): f for f in res.facts}
    assert (
        facts_by_subj[("app.http_endpoint:GET /admin/users/{user_id}", "authn.mechanism")].value
        == "jwt"
    )
    assert (
        facts_by_subj[
            ("app.http_endpoint:GET /admin/users/{user_id}", "authz.object_level_check")
        ].value
        is True
    )
    _assert_all_evidence_resolvable(tree, res)


def test_FR_C_5_fastapi_adapter_pure_entry_points_auth_data_outbound() -> None:
    """FR-C-5: FastAPI adapter purely extracts entry points, auth facts, stores, calls."""
    tree = FileTree.from_dict(
        {
            "app/security.py": (
                "from fastapi.security import OAuth2PasswordBearer\n"
                "oauth2_scheme = OAuth2PasswordBearer(tokenUrl='token')\n"
                "def require_user():\n"
                "    return {'sub': 'u1'}\n"
            ),
            "app/routes.py": (
                "from fastapi import APIRouter, Depends\n"
                "import httpx\n"
                "from app.security import require_user, oauth2_scheme\n"
                "router = APIRouter()\n"
                "@router.post('/payments/{account_id}')\n"
                "async def pay(account_id: str, user=Depends(require_user)):\n"
                "    resp = httpx.post('https://fraud.example.com/score', json={'a': account_id})\n"
                "    return {'ok': True, 'status': resp.status_code}\n"
            ),
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from sqlalchemy import create_engine\n"
                "from app.routes import router\n"
                "engine = create_engine('postgresql+psycopg://db/payments')\n"
                "app = FastAPI()\n"
                "app.include_router(router, prefix='/api/v1')\n"
                "@app.get('/health')\n"
                "def health():\n"
                "    return {'status': 'ok'}\n"
            ),
        }
    )

    adapter = FastAPIAdapter()
    detection = adapter.detect(tree)
    assert detection.matched is True

    # Verify adapter determinism & purity (repeated calls yield identical outputs)
    results_1 = run_matching_adapters(tree, adapters=(adapter,))
    results_2 = run_matching_adapters(tree, adapters=(adapter,))
    assert len(results_1) == 1
    assert results_1[0].model_dump() == results_2[0].model_dump()

    res = results_1[0]
    ep_keys = {ep.stable_key for ep in res.entry_points}
    assert "app.http_endpoint:GET /health" in ep_keys
    assert "app.http_endpoint:POST /api/v1/payments/{account_id}" in ep_keys

    facts_by_subj = {(f.subject_stable_key, f.key): f for f in res.facts}
    pay_authn = facts_by_subj[
        ("app.http_endpoint:POST /api/v1/payments/{account_id}", "authn.required")
    ]
    assert pay_authn.value is True
    assert pay_authn.status == FactStatus.PROPOSED

    health_authn = facts_by_subj[("app.http_endpoint:GET /health", "authn.required")]
    assert health_authn.status == FactStatus.UNKNOWN
    assert health_authn.value == {"unknown": True}

    node_types = {n.node_type for n in res.nodes}
    assert "datastore" in node_types
    assert "external_system" in node_types
    _assert_all_evidence_resolvable(tree, res)


def test_FR_C_5_flask_adapter_blueprints_and_auth_decorators() -> None:
    """FR-C-5: Flask adapter extracts Blueprint routes, decorators, stores, and HTTP calls."""
    tree = FileTree.from_dict(
        {
            "shop/blueprints.py": (
                "from flask import Blueprint\n"
                "from flask_login import login_required\n"
                "import requests\n"
                "bp = Blueprint('orders', __name__, url_prefix='/orders')\n"
                "@bp.route('/<int:order_id>', methods=['GET', 'DELETE'])\n"
                "@login_required\n"
                "def manage_order(order_id: int):\n"
                "    requests.get('http://legacy-erp.internal/orders')\n"
                "    return {'id': order_id}\n"
            ),
            "shop/app.py": (
                "from flask import Flask\n"
                "from flask_sqlalchemy import SQLAlchemy\n"
                "from shop.blueprints import bp\n"
                "app = Flask(__name__)\n"
                "db = SQLAlchemy(app)\n"
                "app.register_blueprint(bp)\n"
                "@app.get('/ping')\n"
                "def ping():\n"
                "    return 'pong'\n"
            ),
        }
    )

    adapter = FlaskAdapter()
    assert adapter.detect(tree).matched is True

    results = run_matching_adapters(tree, adapters=(adapter,))
    assert len(results) == 1
    res = results[0]

    ep_keys = {ep.stable_key for ep in res.entry_points}
    assert "app.http_endpoint:GET /ping" in ep_keys
    assert "app.http_endpoint:GET /orders/<int:order_id>" in ep_keys
    assert "app.http_endpoint:DELETE /orders/<int:order_id>" in ep_keys

    facts_by_subj = {(f.subject_stable_key, f.key): f for f in res.facts}
    assert (
        facts_by_subj[("app.http_endpoint:DELETE /orders/<int:order_id>", "authn.required")].value
        is True
    )
    assert (
        facts_by_subj[("app.http_endpoint:GET /ping", "authn.required")].status
        == FactStatus.UNKNOWN
    )

    # Plaintext http:// outbound call records transport.encrypted=False with searched[]
    http_fact = next(f for f in res.facts if f.key == "transport.encrypted")
    assert http_fact.value is False
    assert http_fact.searched
    _assert_all_evidence_resolvable(tree, res)


def test_FR_C_5_django_adapter_urls_drf_permissions_and_settings() -> None:
    """FR-C-5: Django adapter extracts urls/DRF routes, permissions, and ORM models."""
    tree = FileTree.from_dict(
        {
            "project/settings.py": (
                "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql'}}\n"
                "REST_FRAMEWORK = {\n"
                "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']\n"
                "}\n"
            ),
            "project/models.py": (
                "from django.db import models\n"
                "class LedgerEntry(models.Model):\n"
                "    amount = models.IntegerField()\n"
            ),
            "project/views.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from rest_framework.permissions import AllowAny, IsAuthenticated\n"
                "from rest_framework.views import APIView\n"
                "@login_required\n"
                "def order_detail(request, order_id):\n"
                "    return {'id': order_id}\n"
                "class PublicHealthView(APIView):\n"
                "    permission_classes = [AllowAny]\n"
                "    def get(self, request):\n"
                "        return {'status': 'ok'}\n"
                "class AdminReportView(APIView):\n"
                "    permission_classes = [IsAuthenticated]\n"
                "    def post(self, request):\n"
                "        return {'generated': True}\n"
            ),
            "project/urls.py": (
                "from django.urls import path\n"
                "from project import views\n"
                "urlpatterns = [\n"
                "    path('orders/<uuid:order_id>/', views.order_detail),\n"
                "    path('health/', views.PublicHealthView.as_view()),\n"
                "    path('reports/', views.AdminReportView.as_view()),\n"
                "]\n"
            ),
        }
    )

    adapter = DjangoAdapter()
    assert adapter.detect(tree).matched is True
    results = run_matching_adapters(tree, adapters=(adapter,))
    assert len(results) == 1
    res = results[0]

    ep_keys = {ep.stable_key for ep in res.entry_points}
    assert "app.http_endpoint:ANY /orders/<uuid:order_id>/" in ep_keys
    assert "app.http_endpoint:GET /health/" in ep_keys
    assert "app.http_endpoint:POST /reports/" in ep_keys

    facts_by_subj = {(f.subject_stable_key, f.key): f for f in res.facts}
    assert (
        facts_by_subj[("app.http_endpoint:ANY /orders/<uuid:order_id>/", "authn.required")].value
        is True
    )
    assert facts_by_subj[("app.http_endpoint:POST /reports/", "authn.required")].value is True
    public_fact = facts_by_subj[("app.http_endpoint:GET /health/", "authn.required")]
    assert public_fact.value is False
    assert public_fact.searched

    assert any(n.node_type == "datastore" for n in res.nodes)
    _assert_all_evidence_resolvable(tree, res)


@pytest.mark.parametrize("adapter", [FastAPIAdapter(), FlaskAdapter(), DjangoAdapter()])
def test_FR_C_5_adapters_do_not_false_trigger_on_empty_tree(adapter: object) -> None:
    """FR-C-5: Unmatched adapters report matched=False without fabricating elements."""
    empty_tree = FileTree.from_dict({"README.md": "# plain markdown\n"})
    det = adapter.detect(empty_tree)  # type: ignore[attr-defined]
    assert det.matched is False
