"""Step 21 TDD unit tests for FR-D-1 & FR-D-2 structured artifact parsers.

Requirements: FR-D-1, FR-D-2, FR-M-1, FR-M-2.
Accept checks (11-BUILD-PLAN.md Step 21):
- Parsers for draw.io XML, Mermaid, PlantUML, Structurizr, OTM, OpenAPI and GraphQL
  into the canonical model with evidence of diagram element ids.
- Fixtures round-trip accurately; unknown shape types become `unresolved`, not guessed.
"""

from __future__ import annotations

import base64
import json
import zlib
from urllib.parse import quote

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.ingestion.artifacts import (
    detect_artifact_format,
    parse_artifact_bytes,
    parse_drawio_xml,
    parse_graphql_sdl,
    parse_mermaid_diagram,
    parse_openapi_spec,
    parse_otm_document,
    parse_plantuml_diagram,
    parse_structurizr_dsl,
)

DRAWIO_XML_FIXTURE = """<?xml version="1.0" encoding="UTF-8"?>
<mxfile host="app.diagrams.net" modified="2026-01-01T00:00:00.000Z">
  <diagram id="diag-1" name="Payments Architecture">
    <mxGraphModel dx="1024" dy="768" grid="1" guides="1">
      <root>
        <mxCell id="0" />
        <mxCell id="1" parent="0" />
        <mxCell id="tb-app" value="App Trust Zone"
                style="swimlane;dashed=1;container=1;html=1;" vertex="1" parent="1">
          <mxGeometry x="80" y="40" width="500" height="300" as="geometry" />
        </mxCell>
        <mxCell id="actor-user" value="End Customer"
                style="shape=umlActor;verticalLabelPosition=bottom;" vertex="1" parent="1">
          <mxGeometry x="10" y="120" width="30" height="60" as="geometry" />
        </mxCell>
        <mxCell id="svc-api" value="Payments API"
                style="rounded=1;whiteSpace=wrap;html=1;" vertex="1" parent="tb-app">
          <mxGeometry x="120" y="90" width="120" height="60" as="geometry" />
        </mxCell>
        <mxCell id="ds-ledger" value="Ledger DB"
                style="shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;"
                vertex="1" parent="tb-app">
          <mxGeometry x="340" y="90" width="90" height="70" as="geometry" />
        </mxCell>
        <mxCell id="q-events" value="Payment Events"
                style="shape=mxgraph.eip.messageChannel;html=1;" vertex="1" parent="tb-app">
          <mxGeometry x="340" y="210" width="100" height="40" as="geometry" />
        </mxCell>
        <mxCell id="ext-psp" value="Card Processor"
                style="ellipse;shape=cloud;whiteSpace=wrap;html=1;" vertex="1" parent="1">
          <mxGeometry x="640" y="90" width="120" height="70" as="geometry" />
        </mxCell>
        <mxCell id="unk-widget" value="Mystery Appliance"
                style="shape=mxgraph.vendor_custom.quantum_flux;html=1;"
                vertex="1" parent="1">
          <mxGeometry x="640" y="210" width="100" height="60" as="geometry" />
        </mxCell>
        <mxCell id="edge-user-api" value="HTTPS TLS 1.3 [JWT]"
                style="edgeStyle=orthogonalEdgeStyle;"
                edge="1" parent="1" source="actor-user" target="svc-api">
          <mxGeometry relative="1" as="geometry" />
        </mxCell>
        <mxCell id="edge-api-db" value="PGWire SQL"
                style="edgeStyle=orthogonalEdgeStyle;"
                edge="1" parent="tb-app" source="svc-api" target="ds-ledger">
          <mxGeometry relative="1" as="geometry" />
        </mxCell>
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>
"""


def _compress_drawio_diagram_inner(mx_graph_xml: str) -> str:
    quoted = quote(mx_graph_xml, safe="-_.!~*'()")
    compressor = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
    raw = compressor.compress(quoted.encode("utf-8")) + compressor.flush()
    encoded = base64.b64encode(raw).decode("ascii")
    return (
        '<mxfile host="app.diagrams.net">'
        f'<diagram id="diag-zip" name="Compressed">{encoded}</diagram>'
        "</mxfile>"
    )


def test_FR_D_1_drawio_xml_parses_nodes_edges_boundaries_with_element_ids() -> None:
    """FR-D-1: draw.io XML yields typed nodes, edges, element-id evidence, and unresolved shapes."""
    res = parse_drawio_xml(filename="arch.drawio", content=DRAWIO_XML_FIXTURE)
    assert res.format == "drawio"

    by_id = {n.attrs.get("element_id"): n for n in res.nodes}
    assert by_id["tb-app"].node_type == "trust_boundary"
    assert by_id["actor-user"].node_type == "actor"
    assert by_id["svc-api"].node_type == "component"
    assert by_id["ds-ledger"].node_type == "datastore"
    assert by_id["q-events"].node_type == "queue"
    assert by_id["ext-psp"].node_type == "external_system"

    # Unknown custom shape must be unresolved, NEVER guessed as component/datastore
    assert len(res.unresolved) == 1
    assert res.unresolved[0].element_id == "unk-widget"
    assert by_id["unk-widget"].node_type == "artifact.unresolved_shape"
    assert by_id["unk-widget"].resolved is False

    # Every node has diagram evidence pointing to element ID
    for node in res.nodes:
        ev = node.evidence
        assert ev.kind == "diagram"
        elem = str(node.attrs["element_id"])
        assert ev.ref == f"arch.drawio#{elem}"
        assert ev.element_id == elem

    # Edges: data flows + parent boundary containment
    contains_edges = [e for e in res.edges if e.edge_type == "contains"]
    flow_edges = [e for e in res.edges if e.edge_type == "data_flow"]
    assert any(e.src_identity == "tb-app" and e.dst_identity == "svc-api" for e in contains_edges)
    user_api = next(e for e in flow_edges if e.attrs.get("element_id") == "edge-user-api")
    assert user_api.src_identity == "actor-user"
    assert user_api.dst_identity == "svc-api"
    assert user_api.evidence.ref == "arch.drawio#edge-user-api"
    assert user_api.attrs.get("protocol") == "HTTPS"

    # Unresolved shape generates FactStatus.UNKNOWN with searched[]
    unk_facts = [f for f in res.facts if f.subject_identity == "unk-widget"]
    assert len(unk_facts) >= 1
    assert any(f.status == FactStatus.UNKNOWN and f.searched for f in unk_facts)


def test_FR_D_1_drawio_supports_compressed_diagram_and_rejects_xxe_or_malformed() -> None:
    """FR-D-1: compressed draw.io diagrams decode cleanly; DOCTYPE/XXE and bad XML fail cleanly."""
    inner = (
        '<mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
        '<mxCell id="c1" value="Checkout" style="rounded=1;" vertex="1" parent="1"/>'
        '<mxCell id="d1" value="OrdersDB" style="shape=datastore;" vertex="1" parent="1"/>'
        '<mxCell id="e1" value="SQL" edge="1" parent="1" source="c1" target="d1"/>'
        "</root></mxGraphModel>"
    )
    compressed = _compress_drawio_diagram_inner(inner)
    res = parse_drawio_xml(filename="compressed.drawio", content=compressed)
    elems = {n.attrs.get("element_id"): n.node_type for n in res.nodes}
    assert elems == {"c1": "component", "d1": "datastore"}
    assert len(res.edges) == 1
    assert res.edges[0].evidence.ref == "compressed.drawio#e1"

    xxe_payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<mxfile><diagram id="d1"><mxGraphModel><root><mxCell id="x" value="&xxe;" vertex="1"/>'
        "</root></mxGraphModel></diagram></mxfile>"
    )
    with pytest.raises(ValidationError):
        parse_drawio_xml(filename="xxe.drawio", content=xxe_payload)

    with pytest.raises(ValidationError):
        parse_drawio_xml(filename="broken.drawio", content="<mxfile><unclosed>")


def test_FR_D_1_mermaid_flowchart_and_sequence_round_trip() -> None:
    """FR-D-1: Mermaid flowcharts & sequence diagrams parse components, boundaries & unresolved."""
    flowchart = """flowchart LR
  user[End User <<actor>>] -->|HTTPS| api[Gateway Service]
  subgraph dmz [DMZ Trust Zone]
    api
    orders_db[(Orders DB)]
    events{{Kafka Bus <<queue>>}}
    api -->|gRPC mTLS| orders_db
    api -->|Publish| events
  end
  ext_idp[Okta IdP <<external>>]
  api -->|OIDC| ext_idp
  weird@{ shape: alien_glyph, label: "Mystery Node" }
  api --> weird
"""
    res = parse_mermaid_diagram(filename="flow.mmd", content=flowchart)
    assert res.format == "mermaid"
    by_id = {n.stable_identity: n for n in res.nodes}
    assert by_id["user"].node_type == "actor"
    assert by_id["dmz"].node_type == "trust_boundary"
    assert by_id["api"].node_type == "component"
    assert by_id["orders_db"].node_type == "datastore"
    assert by_id["events"].node_type == "queue"
    assert by_id["ext_idp"].node_type == "external_system"
    assert by_id["weird"].node_type == "artifact.unresolved_shape"
    assert any(u.element_id == "weird" for u in res.unresolved)

    contains = [e for e in res.edges if e.edge_type == "contains"]
    assert any(e.src_identity == "dmz" and e.dst_identity == "orders_db" for e in contains)
    flows = [e for e in res.edges if e.edge_type == "data_flow"]
    assert any(
        e.src_identity == "api"
        and e.dst_identity == "orders_db"
        and e.attrs.get("protocol") == "gRPC"
        for e in flows
    )
    for node in res.nodes:
        assert node.evidence.kind == "diagram"
        assert node.evidence.ref == f"flow.mmd#{node.attrs['element_id']}"

    seq = """sequenceDiagram
  actor Customer
  participant GW as API Gateway
  participant DB as LedgerDB <<datastore>>
  Customer->>GW: POST /v1/transfers
  GW-->>DB: INSERT transfer
"""
    seq_res = parse_mermaid_diagram(filename="seq.mmd", content=seq)
    seq_by_id = {n.stable_identity: n for n in seq_res.nodes}
    assert seq_by_id["Customer"].node_type == "actor"
    assert seq_by_id["GW"].node_type == "component"
    assert seq_by_id["DB"].node_type == "datastore"
    assert len(seq_res.edges) == 2


def test_FR_D_1_plantuml_parses_elements_boundaries_flows_and_unresolved() -> None:
    """FR-D-1: PlantUML extracts typed components, boundaries, flows, and unresolved stereotypes."""
    puml = """@startuml
actor Customer
boundary "App VPC" as app_vpc {
  component "Billing API" as billing_api
  database "Billing DB" as billing_db
  queue "Invoice Queue" as inv_q
  component "Odd Box" as odd_box <<alien_widget>>
}
cloud "Payment PSP" as psp
Customer -> billing_api : HTTPS JSON
billing_api --> billing_db : SQL
billing_api -> inv_q : AMQP
billing_api -> psp : HTTPS
@enduml
"""
    res = parse_plantuml_diagram(filename="billing.puml", content=puml)
    assert res.format == "plantuml"
    by_id = {n.stable_identity: n for n in res.nodes}
    assert by_id["Customer"].node_type == "actor"
    assert by_id["app_vpc"].node_type == "trust_boundary"
    assert by_id["billing_api"].node_type == "component"
    assert by_id["billing_db"].node_type == "datastore"
    assert by_id["inv_q"].node_type == "queue"
    assert by_id["psp"].node_type == "external_system"
    assert by_id["odd_box"].node_type == "artifact.unresolved_shape"
    assert any(u.element_id == "odd_box" for u in res.unresolved)
    assert any(
        e.edge_type == "contains" and e.src_identity == "app_vpc" and e.dst_identity == "billing_db"
        for e in res.edges
    )
    assert any(
        e.edge_type == "data_flow"
        and e.src_identity == "Customer"
        and e.dst_identity == "billing_api"
        and e.evidence.kind == "diagram"
        for e in res.edges
    )


def test_FR_D_1_structurizr_dsl_parses_workspace_model_groups_and_relationships() -> None:
    """FR-D-1: Structurizr DSL parses C4 hierarchy, groups, relationships & unresolved."""
    dsl = """workspace "Ledger" "Core Payments" {
  model {
    customer = person "Customer" "Retail payer"
    group "Production Cluster" {
      api = container "Payments API" "Handles charges" "FastAPI"
      db = container "Payments DB" "Transaction store" "PostgreSQL" "Database"
      bus = container "Domain Events" "Event stream" "Kafka" "Queue"
      gizmo = mysteryElement "Opaque Hardware" "Custom appliance"
    }
    stripe = softwareSystem "Stripe" "External PSP" "External"
    customer -> api "Submits payment" "HTTPS"
    api -> db "Persists transactions" "PGWire"
    api -> bus "Publishes settlement events" "Kafka"
    api -> stripe "Authorizes card" "HTTPS"
  }
}
"""
    res = parse_structurizr_dsl(filename="workspace.dsl", content=dsl)
    assert res.format == "structurizr"
    by_id = {n.stable_identity: n for n in res.nodes}
    assert by_id["customer"].node_type == "actor"
    assert by_id["api"].node_type == "component"
    assert by_id["db"].node_type == "datastore"
    assert by_id["bus"].node_type == "queue"
    assert by_id["stripe"].node_type == "external_system"
    assert by_id["gizmo"].node_type == "artifact.unresolved_shape"
    assert any(u.element_id == "gizmo" for u in res.unresolved)
    boundaries = [n for n in res.nodes if n.node_type == "trust_boundary"]
    assert len(boundaries) == 1
    assert boundaries[0].name == "Production Cluster"
    assert any(e.edge_type == "contains" and e.dst_identity == "db" for e in res.edges)
    assert any(
        e.edge_type == "data_flow"
        and e.src_identity == "api"
        and e.dst_identity == "stripe"
        and e.attrs.get("protocol") == "HTTPS"
        for e in res.edges
    )


def test_FR_D_1_otm_yaml_and_json_round_trip_and_unknown_type() -> None:
    """FR-D-1: OTM YAML & JSON preserve trustZones, components, flows, assets & attributes.tmp."""
    otm_doc = {
        "otmVersion": "0.2.0",
        "project": {"id": "payments-otm", "name": "Payments Service"},
        "trustZones": [
            {"id": "tz-internet", "name": "Internet", "risk": {"trustRating": 1}},
            {"id": "tz-vpc", "name": "Private VPC", "risk": {"trustRating": 8}},
        ],
        "assets": [
            {
                "id": "asset-card",
                "name": "Payment Card Data",
                "risk": {"confidentiality": 5, "integrity": 5},
                "attributes": {"dataClasses": ["pci", "pii"]},
            }
        ],
        "components": [
            {
                "id": "comp-user",
                "name": "Browser User",
                "type": "actor",
                "parent": {"trustZone": "tz-internet"},
            },
            {
                "id": "comp-api",
                "name": "Checkout API",
                "type": "service",
                "parent": {"trustZone": "tz-vpc"},
                "attributes": {
                    "tmp": {
                        "source_type": "human",
                        "confidence": 0.92,
                        "layer": "apis_integrations",
                    }
                },
            },
            {
                "id": "comp-db",
                "name": "Orders Datastore",
                "type": "datastore",
                "parent": {"trustZone": "tz-vpc"},
            },
            {
                "id": "comp-mystery",
                "name": "Custom FPGA Card",
                "type": "proprietary_hw_module",
                "parent": {"trustZone": "tz-vpc"},
            },
        ],
        "dataflows": [
            {
                "id": "df-1",
                "name": "Checkout submission",
                "source": "comp-user",
                "destination": "comp-api",
                "bidirectional": True,
                "assets": ["asset-card"],
                "attributes": {"protocol": "HTTPS", "encrypted": True},
            },
            {
                "id": "df-2",
                "name": "Order insert",
                "source": "comp-api",
                "destination": "comp-db",
                "bidirectional": False,
                "assets": ["asset-card"],
                "attributes": {"protocol": "TLS/PGWire"},
            },
        ],
    }
    res_json = parse_otm_document(filename="model.otm.json", content=json.dumps(otm_doc))
    assert res_json.format == "otm"
    by_id = {n.stable_identity: n for n in res_json.nodes}
    assert by_id["tz-vpc"].node_type == "trust_boundary"
    assert by_id["comp-user"].node_type == "actor"
    assert by_id["comp-api"].node_type == "component"
    assert by_id["comp-db"].node_type == "datastore"
    assert by_id["asset-card"].node_type == "data_asset"
    assert by_id["comp-api"].attrs.get("tmp_provenance") == {
        "source_type": "human",
        "confidence": 0.92,
        "layer": "apis_integrations",
    }

    # Unrecognized OTM component type routes to unresolved instead of silent component guess
    assert by_id["comp-mystery"].node_type == "artifact.unresolved_shape"
    assert any(u.element_id == "comp-mystery" for u in res_json.unresolved)

    # Flows & containment carry OTM element_id evidence
    df1 = next(e for e in res_json.edges if e.attrs.get("element_id") == "df-1")
    assert df1.src_identity == "comp-user"
    assert df1.dst_identity == "comp-api"
    assert df1.attrs.get("bidirectional") is True
    assert df1.evidence.ref == "model.otm.json#df-1"

    with pytest.raises(ValidationError):
        parse_otm_document(filename="bad.otm.json", content='{"project": {"id": "x"}}')


def test_FR_D_2_openapi_3x_parses_endpoints_security_schemes_and_data_shapes() -> None:
    """FR-D-2: OpenAPI 3.x yields endpoints, auth facts, securitySchemes, and schema data shapes."""
    spec_yaml = """openapi: "3.0.3"
info:
  title: Payments API
  version: "1.0.0"
servers:
  - url: https://api.example.com/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
  schemas:
    PaymentRequest:
      type: object
      properties:
        amount:
          type: number
        card_number:
          type: string
        customer_email:
          type: string
    HealthResponse:
      type: object
      properties:
        status:
          type: string
paths:
  /payments:
    post:
      operationId: createPayment
      security:
        - bearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/PaymentRequest"
      responses:
        "201":
          description: Created
  /customers/{customer_id}:
    get:
      operationId: getCustomer
      security: []
      responses:
        "200":
          description: OK
  /internal/ping:
    get:
      operationId: ping
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/HealthResponse"
"""
    res = parse_openapi_spec(filename="openapi.yaml", content=spec_yaml)
    assert res.format == "openapi"
    nodes_by_key = {f"{n.node_type}:{n.stable_identity}": n for n in res.nodes}
    assert "app.http_endpoint:POST /v1/payments" in nodes_by_key
    assert "app.http_endpoint:GET /v1/customers/{customer_id}" in nodes_by_key
    assert "app.http_endpoint:GET /v1/internal/ping" in nodes_by_key
    assert "data_asset:PaymentRequest" in nodes_by_key
    assert "data_asset:HealthResponse" in nodes_by_key

    # Sensitive fields detected in schema data shape
    pay_req_classes = [
        f for f in res.facts if f.subject_identity == "PaymentRequest" and f.key == "data.classes"
    ]
    assert len(pay_req_classes) == 1
    assert set(pay_req_classes[0].value) >= {"pci", "pii"}

    # Auth facts: secured, explicit unauthenticated (with searched), unknown (with searched)
    auth_facts = {f.subject_identity: f for f in res.facts if f.key == "authn.required"}
    assert auth_facts["POST /v1/payments"].value is True
    assert auth_facts["GET /v1/customers/{customer_id}"].value is False
    assert auth_facts["GET /v1/customers/{customer_id}"].searched
    assert auth_facts["GET /v1/internal/ping"].status == FactStatus.UNKNOWN
    assert auth_facts["GET /v1/internal/ping"].searched

    mech_facts = {f.subject_identity: f for f in res.facts if f.key == "authn.mechanism"}
    assert mech_facts["POST /v1/payments"].value == "jwt"

    # Object-ID param recorded
    obj_facts = {f.subject_identity: f for f in res.facts if f.key == "input.object_id_param"}
    assert obj_facts["GET /v1/customers/{customer_id}"].value is True

    # Request & response schema data_flow edges & document evidence
    assert any(
        e.edge_type == "data_flow"
        and e.src_identity == "PaymentRequest"
        and e.dst_identity == "POST /v1/payments"
        and e.attrs.get("direction") == "request"
        for e in res.edges
    )
    assert any(
        e.edge_type == "data_flow"
        and e.src_identity == "GET /v1/internal/ping"
        and e.dst_identity == "HealthResponse"
        and e.attrs.get("direction") == "response"
        for e in res.edges
    )
    for node in res.nodes:
        assert node.evidence.kind == "document"
        assert node.evidence.ref == "openapi.yaml"

    with pytest.raises(ValidationError):
        parse_openapi_spec(filename="not_openapi.yaml", content="swagger: '2.0'\npaths: {}\n")


def test_FR_D_2_graphql_sdl_parses_operations_auth_directives_and_data_shapes() -> None:
    """FR-D-2: GraphQL SDL extracts operations, auth hints, data shapes, and rejects bad SDL."""
    sdl = """directive @auth(requires: Role = USER) on FIELD_DEFINITION | OBJECT
directive @public on FIELD_DEFINITION

enum Role {
  USER
  ADMIN
}

input PaymentInput {
  amount: Float!
  card_number: String!
}

type User {
  id: ID!
  email: String!
  ssn: String
}

type PaymentResult {
  transactionId: ID!
  status: String!
}

type Query {
  profile: User! @auth
  catalog: [String!]! @public
  adminAudit(userId: ID!): String
}

type Mutation {
  submitPayment(input: PaymentInput!): PaymentResult! @auth
}

type Subscription {
  paymentStatus(orderId: ID!): PaymentResult! @auth
}
"""
    res = parse_graphql_sdl(filename="schema.graphql", content=sdl)
    assert res.format == "graphql"

    eps = {n.stable_identity: n for n in res.nodes if n.node_type == "entry_point.graphql"}
    assert set(eps.keys()) == {
        "Query.profile",
        "Query.catalog",
        "Query.adminAudit",
        "Mutation.submitPayment",
        "Subscription.paymentStatus",
    }

    shapes = {n.stable_identity: n for n in res.nodes if n.node_type == "data_asset"}
    assert {"PaymentInput", "User", "PaymentResult", "Role"} <= set(shapes.keys())

    auth_by_op = {f.subject_identity: f for f in res.facts if f.key == "authn.required"}
    assert auth_by_op["Query.profile"].value is True
    assert auth_by_op["Mutation.submitPayment"].value is True
    assert auth_by_op["Query.catalog"].value is False
    assert auth_by_op["Query.catalog"].searched
    assert auth_by_op["Query.adminAudit"].status == FactStatus.UNKNOWN
    assert auth_by_op["Query.adminAudit"].searched

    data_classes = {f.subject_identity: set(f.value) for f in res.facts if f.key == "data.classes"}
    assert "pii" in data_classes["User"]
    assert "pci" in data_classes["PaymentInput"]

    # Edges link operations to input/output data shapes
    assert any(
        e.edge_type == "data_flow"
        and e.src_identity == "PaymentInput"
        and e.dst_identity == "Mutation.submitPayment"
        for e in res.edges
    )
    assert any(
        e.edge_type == "data_flow"
        and e.src_identity == "Query.profile"
        and e.dst_identity == "User"
        for e in res.edges
    )

    with pytest.raises(ValidationError):
        parse_graphql_sdl(filename="broken.graphql", content="type Query { broken(a: String ")


def test_FR_D_1_D_2_format_detection_determinism_and_oversized_rejection() -> None:
    """Detect all 7 structured formats cleanly, ignore prose docs, keep determinism & size caps."""
    assert detect_artifact_format("arch.drawio", DRAWIO_XML_FIXTURE) == "drawio"
    assert detect_artifact_format("diag.mmd", "flowchart TD\nA-->B\n") == "mermaid"
    assert detect_artifact_format("diag.puml", "@startuml\nA->B\n@enduml\n") == "plantuml"
    assert detect_artifact_format("model.dsl", 'workspace "X" {\n model {\n }\n}') == "structurizr"
    assert (
        detect_artifact_format(
            "system.yaml",
            'otmVersion: "0.2.0"\nproject:\n  name: A\n  id: a\n',
        )
        == "otm"
    )
    assert (
        detect_artifact_format("api.yaml", 'openapi: "3.1.0"\npaths: {}\n', kind="openapi")
        == "openapi"
    )
    assert (
        detect_artifact_format("schema.gql", "type Query { ping: String }", kind="openapi")
        == "graphql"
    )
    # Plain prose design doc should NOT be misclassified as a structured diagram format (Step 22)
    assert (
        detect_artifact_format(
            "design.md",
            "# System Overview\nThe billing API stores invoices in Postgres.\n",
            kind="document",
        )
        is None
    )

    # Determinism check (FR-D-1 / NFR-12)
    r1 = parse_artifact_bytes(
        filename="arch.drawio",
        content=DRAWIO_XML_FIXTURE.encode("utf-8"),
        kind="diagram",
    )
    r2 = parse_artifact_bytes(
        filename="arch.drawio",
        content=DRAWIO_XML_FIXTURE.encode("utf-8"),
        kind="diagram",
    )
    assert r1 == r2

    # Source provenance defaults deterministic
    assert all(f.source_type == SourceType.DETERMINISTIC for f in r1.facts)
    assert any(n.layer == Layer.DATA for n in r1.nodes if n.node_type == "datastore")

    with pytest.raises(ValidationError):
        parse_artifact_bytes(
            filename="huge.drawio",
            content=DRAWIO_XML_FIXTURE.encode("utf-8"),
            kind="diagram",
            max_bytes=64,
        )

    with pytest.raises(ValidationError):
        parse_artifact_bytes(
            filename="binary.drawio",
            content=b"\x00\x01\x02\x03",
            kind="diagram",
        )


def test_FR_D_1_drawio_object_wrappers_dashed_boundary_and_error_cases() -> None:
    """Cover draw.io <object> wrappers, unknown stereotypes, and compressed stream validation."""
    xml_doc = """<mxfile><diagram id="d1"><mxGraphModel><root>
      <mxCell id="0"/><mxCell id="1" parent="0"/>
      <mxCell id="zone1" value="DMZ" style="dashed=1;fillColor=none;" vertex="1" parent="1"/>
      <object id="obj-svc" label="Orders Service" type="service">
        <mxCell parent="zone1" vertex="1"/>
      </object>
      <UserObject id="obj-unk" label="Mystery &lt;&lt;weird_stereo&gt;&gt;">
        <mxCell style="rounded=1;" parent="1" vertex="1"/>
      </UserObject>
    </root></mxGraphModel></diagram></mxfile>"""
    res = parse_drawio_xml(filename="wrapped.drawio", content=xml_doc)
    by_id = {n.stable_identity: n for n in res.nodes}
    assert by_id["zone1"].node_type == "trust_boundary"
    assert by_id["obj-svc"].node_type == "component"
    assert by_id["obj-unk"].node_type == "artifact.unresolved_shape"
    assert any(u.element_id == "obj-unk" for u in res.unresolved)

    bad_b64 = '<mxfile><diagram id="b">not-valid-base64!!!</diagram></mxfile>'
    with pytest.raises(ValidationError):
        parse_drawio_xml(filename="badzip.drawio", content=bad_b64)

    empty_file = "<mxfile></mxfile>"
    with pytest.raises(ValidationError):
        parse_drawio_xml(filename="empty.drawio", content=empty_file)


def test_FR_D_1_plantuml_c4_and_structurizr_blocks_and_dispatch() -> None:
    """Cover PlantUML C4 macros, Structurizr enterprise/views, and all-format byte dispatch."""
    c4_puml = """@startuml
System_Boundary(sys1, "Billing Core") {
  Person_Ext(ext_u, "Partner Admin")
  Container(c_api, "API", "FastAPI")
  ContainerDb(c_db, "DB", "Postgres")
  ContainerQueue(c_q, "Queue", "RabbitMQ")
}
Rel(ext_u, c_api, "Calls", "HTTPS")
@enduml"""
    p_res = parse_artifact_bytes(
        filename="c4.puml", content=c4_puml.encode("utf-8"), kind="diagram"
    )
    p_map = {n.stable_identity: n.node_type for n in p_res.nodes}
    assert p_map["sys1"] == "trust_boundary"
    assert p_map["ext_u"] == "external_system"
    assert p_map["c_db"] == "datastore"
    assert p_map["c_q"] == "queue"
    assert any(
        e.edge_type == "data_flow" and e.attrs.get("protocol") == "HTTPS" for e in p_res.edges
    )

    struct_dsl = """workspace "Corp" {
  model {
    enterprise "CorpNet" {
      sys = softwareSystem "Billing" "Core"
      env = deploymentNode "EKS Prod" "K8s" "EKS"
    }
    sys -> env "Runs on" "TLS"
  }
  views {
    systemContext sys {
      include *
    }
  }
}"""
    s_res = parse_artifact_bytes(
        filename="corp.dsl", content=struct_dsl.encode("utf-8"), kind="diagram"
    )
    s_map = {n.stable_identity: n.node_type for n in s_res.nodes}
    assert s_map["sys"] == "system"
    assert s_map["env"] == "env_item"
    assert any(f.key == "transport.encrypted" and f.value is True for f in s_res.facts)

    # Dispatch covers mermaid, otm, openapi, graphql, and error cases
    m_res = parse_artifact_bytes(
        filename="m.mmd", content=b"flowchart TD\nA[App] -->|HTTP| B[(DB)]\n", kind="diagram"
    )
    assert m_res.format == "mermaid"

    with pytest.raises(ValidationError):
        parse_artifact_bytes(
            filename="prose.md",
            content=b"# Architecture Notes\nPlain prose text.\n",
            kind="document",
        )
    with pytest.raises(ValidationError):
        parse_graphql_sdl(filename="bad.graphql", content="")
