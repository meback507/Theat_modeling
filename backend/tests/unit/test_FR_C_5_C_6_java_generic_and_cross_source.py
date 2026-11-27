"""Step 10 TDD unit tests: Spring Boot Java adapter, generic extractors, cross-source diff.

Requirements: FR-C-5, FR-C-6, FR-C-8, FR-M-2, AGENTS.md Rules 1 & 2.
"""

from __future__ import annotations

from tmp.core.model.enums import FactStatus
from tmp.ingestion.code.adapters import PYTHON_ADAPTERS, run_matching_adapters
from tmp.ingestion.code.adapters.spring_boot import SpringBootAdapter
from tmp.ingestion.code.cross_source import compare_code_and_specs
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.generic_extract import extract_generic_sources
from tmp.ingestion.code.inventory import inventory_repository
from tmp.ingestion.code.models import AdapterExtractionResult


def _assert_evidence_valid(tree: FileTree, result: AdapterExtractionResult) -> None:
    for ep in result.entry_points:
        assert tree.resolve_evidence(ep.evidence.ref, ep.evidence.start_line, ep.evidence.end_line)
    for fact in result.facts:
        if fact.status == FactStatus.UNKNOWN:
            assert fact.searched
        else:
            assert len(fact.evidence) >= 1
        if fact.value is False:
            assert fact.searched
        for ev in fact.evidence:
            assert tree.resolve_evidence(ev.ref, ev.start_line, ev.end_line)


def test_FR_C_5_C_8_spring_boot_adapter_and_maven_gradle_dependencies() -> None:
    """FR-C-5, FR-C-8: Spring Boot adapter extracts routes, annotations, stores, outbound calls."""
    tree = FileTree.from_dict(
        {
            "pom.xml": (
                "<project>\n"
                "  <dependencies>\n"
                "    <dependency>\n"
                "      <groupId>org.springframework.boot</groupId>\n"
                "      <artifactId>spring-boot-starter-web</artifactId>\n"
                "      <version>3.4.0</version>\n"
                "    </dependency>\n"
                "  </dependencies>\n"
                "</project>\n"
            ),
            "build.gradle": (
                "dependencies {\n"
                "    implementation 'org.springframework.boot:spring-boot-starter-security:3.4.0'\n"
                "}\n"
            ),
            "src/main/resources/application.yml": (
                "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/orders\n"
            ),
            "src/main/java/com/acme/orders/SecurityConfig.java": (
                "package com.acme.orders;\n"
                "import org.springframework.context.annotation.Configuration;\n"
                "@Configuration\n"
                "public class SecurityConfig {\n"
                "    void configure(HttpSecurity http) {\n"
                "        http.oauth2ResourceServer().jwt();\n"
                "        http.authorizeHttpRequests().anyRequest().authenticated();\n"
                "    }\n"
                "}\n"
            ),
            "src/main/java/com/acme/orders/OrderEntity.java": (
                "package com.acme.orders;\n"
                "import jakarta.persistence.Entity;\n"
                "@Entity\n"
                "public class OrderEntity {\n"
                "    private Long id;\n"
                "}\n"
            ),
            "src/main/java/com/acme/orders/OrderController.java": (
                "package com.acme.orders;\n"
                "import org.springframework.security.access.prepost.PreAuthorize;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                "import org.springframework.web.client.RestTemplate;\n"
                "import jakarta.annotation.security.PermitAll;\n"
                "@RestController\n"
                '@RequestMapping("/api/orders")\n'
                "public class OrderController {\n"
                "    @PermitAll\n"
                '    @GetMapping("/health")\n'
                '    public String health() { return "ok"; }\n'
                "    @PreAuthorize(\"hasRole('USER')\")\n"
                '    @GetMapping("/{orderId}")\n'
                '    public String getOrder() { return "order"; }\n'
                '    @PostMapping("/charge")\n'
                "    public void charge() {\n"
                "        new RestTemplate().postForObject(\n"
                '            "https://payments.example.com/charge", null, String.class\n'
                "        );\n"
                "    }\n"
                "}\n"
            ),
        }
    )

    inv = inventory_repository(tree)
    assert inv.languages["java"] == 3
    deps = {(d.ecosystem, d.name): d for d in inv.dependencies}
    assert ("maven", "org.springframework.boot:spring-boot-starter-web") in deps
    assert deps[("maven", "org.springframework.boot:spring-boot-starter-web")].pinned is True
    assert ("maven", "org.springframework.boot:spring-boot-starter-security") in deps

    adapter = SpringBootAdapter()
    assert adapter.detect(tree, inventory=inv).matched is True
    results = run_matching_adapters(tree, inventory=inv, adapters=(*PYTHON_ADAPTERS, adapter))
    assert len(results) == 1
    res = results[0]
    assert res.adapter == "spring_boot"

    ep_keys = {ep.stable_key for ep in res.entry_points}
    assert "app.http_endpoint:GET /api/orders/health" in ep_keys
    assert "app.http_endpoint:GET /api/orders/{orderId}" in ep_keys
    assert "app.http_endpoint:POST /api/orders/charge" in ep_keys

    facts_by_subj = {(f.subject_stable_key, f.key): f for f in res.facts}
    health_authn = facts_by_subj[("app.http_endpoint:GET /api/orders/health", "authn.required")]
    assert health_authn.value is False
    assert health_authn.searched

    order_authn = facts_by_subj[("app.http_endpoint:GET /api/orders/{orderId}", "authn.required")]
    assert order_authn.value is True

    charge_authn = facts_by_subj[("app.http_endpoint:POST /api/orders/charge", "authn.required")]
    assert charge_authn.value is True

    node_types = {n.node_type for n in res.nodes}
    assert "datastore" in node_types
    assert "external_system" in node_types
    _assert_evidence_valid(tree, res)


def test_FR_C_6_generic_extraction_openapi_routes_ingress_and_ports() -> None:
    """FR-C-6: Generic extractor handles OpenAPI, route dumps, ingress, and container ports."""
    openapi_only = FileTree.from_dict(
        {
            "openapi.yaml": (
                "openapi: 3.0.3\n"
                "info:\n"
                "  title: Ledger\n"
                "  version: '1.0'\n"
                "components:\n"
                "  securitySchemes:\n"
                "    bearerAuth:\n"
                "      type: http\n"
                "      scheme: bearer\n"
                "paths:\n"
                "  /health:\n"
                "    get:\n"
                "      security: []\n"
                "      responses: {'200': {description: ok}}\n"
                "  /transfers:\n"
                "    post:\n"
                "      security:\n"
                "        - bearerAuth: []\n"
                "      responses: {'201': {description: created}}\n"
                "  /audit:\n"
                "    get:\n"
                "      responses: {'200': {description: ok}}\n"
            )
        }
    )
    assert run_matching_adapters(openapi_only) == []
    gen = extract_generic_sources(openapi_only)
    assert len(gen.entry_points) == 3
    assert all(ep.meta.get("extraction_tier") == "generic" for ep in gen.entry_points)
    facts_by_subj = {(f.subject_stable_key, f.key): f for f in gen.facts}
    assert facts_by_subj[("app.http_endpoint:GET /health", "authn.required")].value is False
    assert facts_by_subj[("app.http_endpoint:POST /transfers", "authn.required")].value is True
    assert facts_by_subj[("app.http_endpoint:POST /transfers", "authn.mechanism")].value == "jwt"
    assert (
        facts_by_subj[("app.http_endpoint:GET /audit", "authn.required")].status
        == FactStatus.UNKNOWN
    )

    infra_tree = FileTree.from_dict(
        {
            "routes.txt": (
                "GET /legacy/users UsersController#index\nPOST /legacy/login Auth#login\n"
            ),
            "routes.json": (
                '{"routes": [{"method": "PUT", "path": "/legacy/profile", "handler": "prof"}]}'
            ),
            "api/openapi.json": (
                '{"swagger": "2.0", "servers": [{"url": "/v2"}], '
                '"securityDefinitions": {"oauth": {"type": "oauth2"}}, '
                '"security": [{"oauth": []}], '
                '"paths": {"/widgets": {"get": {"operationId": "listWidgets"}}}}'
            ),
            "k8s/ingress.yaml": (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: Ingress\n"
                "spec:\n"
                "  tls:\n"
                "    - hosts: [app.example.com]\n"
                "  rules:\n"
                "    - http:\n"
                "        paths:\n"
                "          - path: /gateway/orders\n"
            ),
            "k8s/httproute.yaml": (
                "apiVersion: gateway.networking.k8s.io/v1\n"
                "kind: HTTPRoute\n"
                "spec:\n"
                "  rules:\n"
                "    - matches:\n"
                "        - path:\n"
                "            value: /edge/catalog\n"
            ),
            "docker-compose.yml": ('services:\n  web:\n    ports:\n      - "8443:9000"\n'),
            "nginx/site.conf": "server {\n  listen 8443 ssl;\n  location /proxy/pay {}\n}\n",
            "Dockerfile": "FROM python:3.12-slim\nEXPOSE 8080/tcp\n",
        }
    )
    gen_infra = extract_generic_sources(infra_tree)
    infra_keys = {ep.stable_key for ep in gen_infra.entry_points}
    assert "app.http_endpoint:GET /legacy/users" in infra_keys
    assert "app.http_endpoint:PUT /legacy/profile" in infra_keys
    assert "app.http_endpoint:GET /v2/widgets" in infra_keys
    assert "app.http_endpoint:ANY /gateway/orders" in infra_keys
    assert "app.http_endpoint:ANY /edge/catalog" in infra_keys
    assert "app.http_endpoint:ANY /proxy/pay" in infra_keys
    assert "entry_point.port:tcp/9000" in infra_keys
    assert any("8080" in ep.stable_key for ep in gen_infra.entry_points)
    infra_facts = {(f.subject_stable_key, f.key): f for f in gen_infra.facts}
    assert infra_facts[("app.http_endpoint:GET /v2/widgets", "authn.mechanism")].value == "oauth2"


def test_FR_C_6_cross_source_comparison_code_vs_spec_mismatches() -> None:
    """FR-C-6: Code vs OpenAPI mismatch produces structured candidate facts for the gate."""
    tree = FileTree.from_dict(
        {
            "app/main.py": (
                "from fastapi import Depends, FastAPI\n"
                "app = FastAPI()\n"
                "def auth():\n"
                "    return {'id': 'u'}\n"
                "@app.get('/health')\n"
                "def health():\n"
                "    return {'ok': True}\n"
                "@app.post('/payments')\n"
                "def pay(user=Depends(auth)):\n"
                "    return {'paid': True}\n"
                "@app.get('/internal-debug')\n"
                "def debug():\n"
                "    return {'debug': True}\n"
            ),
            "openapi.yaml": (
                "openapi: 3.0.3\n"
                "info:\n"
                "  title: Pay\n"
                "  version: '1'\n"
                "paths:\n"
                "  /health:\n"
                "    get:\n"
                "      security: []\n"
                "  /payments:\n"
                "    post:\n"
                "      security: []\n"
                "  /undocumented-in-code:\n"
                "    delete:\n"
                "      responses: {'204': {description: deleted}}\n"
            ),
        }
    )

    from tmp.ingestion.code.adapters.fastapi import FastAPIAdapter

    adapter_results = run_matching_adapters(tree, adapters=(FastAPIAdapter(),))
    generic_result = extract_generic_sources(tree)
    report = compare_code_and_specs(adapter_results=adapter_results, generic_result=generic_result)

    kinds = {m.kind for m in report.mismatches}
    assert "spec_only_endpoint" in kinds
    assert "code_only_endpoint" in kinds
    assert "auth_mismatch" in kinds
    assert len(report.candidate_facts) >= 3
    for fact in report.candidate_facts:
        assert fact.key == "api.spec_mismatch"
        assert len(fact.evidence) >= 1
        for ev in fact.evidence:
            assert tree.resolve_evidence(ev.ref, ev.start_line, ev.end_line)
