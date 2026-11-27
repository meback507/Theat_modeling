"""Step 12 TDD unit tests: deployment artifact parsers and environment profile assembler.

Requirements: FR-C-9, FR-E-1, FR-E-2, FR-E-3, FR-M-2, FR-M-5.
"""

from __future__ import annotations

import os
import subprocess
from typing import Any

import pytest

from tmp.core.common.ids import uuid7
from tmp.core.model.entities import Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.environment import (
    ENVIRONMENT_PROFILE_FIELDS,
    assemble_environment_profile,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.ingestion.code.deploy_artifacts import extract_deployment_artifacts
from tmp.ingestion.code.file_tree import FileTree


def _facts_by_key(facts: tuple[Any, ...] | list[Any], key: str) -> list[Any]:
    return [f for f in facts if f.key == key]


def test_FR_C_9_dockerfile_and_compose_parsers_and_redaction() -> None:
    """FR-C-9, FR-C-13: Dockerfile and Compose yield env_item nodes, facts, and redactions."""
    fake_secret = "DockerCompose" + "SecretToken9876!"
    insecure_tree = FileTree.from_dict(
        {
            "Dockerfile": (
                "FROM python:3.12-slim\n"
                "WORKDIR /app\n"
                "USER root\n"
                f'ENV API_SECRET="{fake_secret}"\n'
                "EXPOSE 8080\n"
                'CMD ["uvicorn", "app.main:app"]\n'
            ),
            "docker-compose.yml": (
                "services:\n"
                "  api:\n"
                "    build: .\n"
                "    privileged: true\n"
                "    cap_add:\n"
                "      - NET_ADMIN\n"
                "    ports:\n"
                '      - "0.0.0.0:8080:8080"\n'
                "    environment:\n"
                f'      - DB_PASSWORD="{fake_secret}"\n'
            ),
        }
    )

    res = extract_deployment_artifacts(insecure_tree)
    assert res.env_items_count >= 1
    assert any(n.node_type == "env_item" for n in res.nodes)

    serialized = res.model_dump_json()
    assert fake_secret not in serialized

    runs_root = _facts_by_key(res.facts, "deploy.runs_as_root")
    assert runs_root and runs_root[0].value is True

    exposure = _facts_by_key(res.facts, "deploy.exposure")
    assert exposure and exposure[0].value == "internet"

    secrets_store = _facts_by_key(res.facts, "secrets.store")
    assert secrets_store and secrets_store[0].value == "env"

    privs = _facts_by_key(res.facts, "deploy.runtime_identity_privileges")
    assert privs and isinstance(privs[0].value, list)
    assert any("privileged" in p or "NET_ADMIN" in p for p in privs[0].value)

    for fact in res.facts:
        for ev in fact.evidence:
            assert fake_secret not in ev.excerpt
            assert insecure_tree.resolve_evidence(ev.ref, ev.start_line, ev.end_line)

    # Negative/safe fixture: non-root Dockerfile + internal Compose networks + secret mount
    safe_tree = FileTree.from_dict(
        {
            "Dockerfile": (
                "FROM python:3.12-slim@sha256:0123456789abcdef\nUSER appuser:appuser\nEXPOSE 8000\n"
            ),
            "compose.yaml": (
                "services:\n"
                "  api:\n"
                "    image: myorg/api:1.2.3\n"
                "    user: '10001:10001'\n"
                "    networks:\n"
                "      - internal_net\n"
                "    secrets:\n"
                "      - db_secret\n"
                "networks:\n"
                "  internal_net:\n"
                "    internal: true\n"
                "secrets:\n"
                "  db_secret:\n"
                "    external: true\n"
            ),
        }
    )
    safe_res = extract_deployment_artifacts(safe_tree)
    safe_root = _facts_by_key(safe_res.facts, "deploy.runs_as_root")
    assert safe_root and safe_root[0].value is False
    safe_seg = _facts_by_key(safe_res.facts, "deploy.network_segmented")
    assert safe_seg and safe_seg[0].value is True
    safe_sec = _facts_by_key(safe_res.facts, "secrets.store")
    assert safe_sec and safe_sec[0].value in {"file", "vault"}


def test_FR_C_9_kubernetes_and_helm_static_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    """FR-C-9, Rule 5: Kubernetes & Helm charts parse statically with zero execution."""
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: pytest.fail("helm/kubectl must never be executed"),
    )

    k8s_tree = FileTree.from_dict(
        {
            "deploy/helm/Chart.yaml": "apiVersion: v2\nname: payments\nversion: 0.1.0\n",
            "deploy/helm/values.yaml": (
                "replicaCount: 2\n"
                "podSecurityContext:\n"
                "  runAsNonRoot: true\n"
                "ingress:\n"
                "  enabled: true\n"
                "  className: nginx\n"
            ),
            "deploy/helm/templates/deployment.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: {{ .Chart.Name }}\n"
                "spec:\n"
                "  replicas: {{ .Values.replicaCount }}\n"
                "  template:\n"
                "    spec:\n"
                "      securityContext:\n"
                "        runAsNonRoot: true\n"
                "      containers:\n"
                "        - name: api\n"
                "          ports:\n"
                "            - containerPort: 8080\n"
            ),
            "deploy/k8s/ingress.yaml": (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: Ingress\n"
                "metadata:\n"
                "  name: payments-ingress\n"
                "  annotations:\n"
                "    kubernetes.io/ingress.class: nginx\n"
                "spec:\n"
                "  rules:\n"
                "    - host: api.example.com\n"
            ),
            "deploy/k8s/networkpolicy.yaml": (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: NetworkPolicy\n"
                "metadata:\n"
                "  name: payments-deny-all\n"
                "spec:\n"
                "  podSelector: {}\n"
                "  policyTypes:\n"
                "    - Ingress\n"
            ),
            "deploy/k8s/rbac.yaml": (
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRole\n"
                "metadata:\n"
                "  name: payments-overpriv\n"
                "rules:\n"
                "  - apiGroups: ['*']\n"
                "    resources: ['*']\n"
                "    verbs: ['*']\n"
            ),
            "deploy/k8s/externalsecret.yaml": (
                "apiVersion: external-secrets.io/v1beta1\n"
                "kind: ExternalSecret\n"
                "metadata:\n"
                "  name: payments-vault-secret\n"
                "spec:\n"
                "  secretStoreRef:\n"
                "    name: vault-backend\n"
                "    kind: ClusterSecretStore\n"
            ),
            "deploy/k8s/servicemonitor.yaml": (
                "apiVersion: monitoring.coreos.com/v1\n"
                "kind: ServiceMonitor\n"
                "metadata:\n"
                "  name: payments-metrics\n"
            ),
        }
    )

    res = extract_deployment_artifacts(k8s_tree)
    assert _facts_by_key(res.facts, "deploy.hosting")[0].value == "k8s"
    assert _facts_by_key(res.facts, "deploy.exposure")[0].value == "internet"
    assert _facts_by_key(res.facts, "deploy.ingress_path")[0].value == "nginx_ingress"
    assert _facts_by_key(res.facts, "deploy.config_management")[0].value == "helm"
    assert _facts_by_key(res.facts, "deploy.network_segmented")[0].value is True
    assert _facts_by_key(res.facts, "deploy.runs_as_root")[0].value is False
    assert _facts_by_key(res.facts, "secrets.store")[0].value == "vault"
    assert _facts_by_key(res.facts, "ops.monitoring.alerting")[0].value is True
    priv_val = _facts_by_key(res.facts, "deploy.runtime_identity_privileges")[0].value
    assert any("*" in item for item in priv_val)

    # Absence check: Deployment without NetworkPolicy or ExternalSecret must NOT invent True
    bare_k8s = FileTree.from_dict(
        {
            "k8s/deploy.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: api\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      containers:\n"
                "        - name: api\n"
            )
        }
    )
    bare_res = extract_deployment_artifacts(bare_k8s)
    bare_seg = _facts_by_key(bare_res.facts, "deploy.network_segmented")
    assert all(f.value is not True for f in bare_seg)


def test_FR_C_9_terraform_and_cloudformation_without_cloud_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-C-9, FR-E-2: Terraform and CloudFormation parse without cloud credentials."""
    for env_key in list(os.environ):
        if env_key.startswith(("AWS_", "GOOGLE_", "AZURE_", "ARM_", "VAULT_")):
            monkeypatch.delenv(env_key, raising=False)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: pytest.fail("terraform/aws cli must never run"),
    )

    tf_tree = FileTree.from_dict(
        {
            "infra/main.tf": (
                'resource "aws_eks_cluster" "app" {\n'
                '  name = "orders-eks"\n'
                "}\n"
                'resource "aws_lb" "public_alb" {\n'
                '  name               = "orders-alb"\n'
                "  internal           = false\n"
                '  load_balancer_type = "application"\n'
                "}\n"
                'resource "aws_security_group" "web_sg" {\n'
                '  name = "orders-web"\n'
                "  ingress {\n"
                "    from_port   = 443\n"
                "    to_port     = 443\n"
                '    cidr_blocks = ["0.0.0.0/0"]\n'
                "  }\n"
                "}\n"
                'resource "aws_iam_policy" "app_policy" {\n'
                '  name = "orders-app"\n'
                '  policy = "{\\"Statement\\":[{\\"Action\\":\\"*\\",\\"Resource\\":\\"*\\"}]}"\n'
                "}\n"
                'resource "aws_secretsmanager_secret" "db_secret" {\n'
                '  name = "orders-db-secret"\n'
                "}\n"
                'resource "aws_cloudwatch_metric_alarm" "high_5xx" {\n'
                '  alarm_name = "orders-5xx"\n'
                "}\n"
            )
        }
    )
    tf_res = extract_deployment_artifacts(tf_tree)
    assert _facts_by_key(tf_res.facts, "deploy.hosting")[0].value == "k8s"
    assert _facts_by_key(tf_res.facts, "deploy.exposure")[0].value == "internet"
    assert _facts_by_key(tf_res.facts, "deploy.ingress_path")[0].value == "alb"
    assert _facts_by_key(tf_res.facts, "deploy.config_management")[0].value == "terraform"
    assert _facts_by_key(tf_res.facts, "secrets.store")[0].value == "kms"
    assert _facts_by_key(tf_res.facts, "ops.monitoring.alerting")[0].value is True
    tf_privs = _facts_by_key(tf_res.facts, "deploy.runtime_identity_privileges")[0].value
    assert any("*" in p for p in tf_privs)

    cfn_tree = FileTree.from_dict(
        {
            "infra/template.yaml": (
                'AWSTemplateFormatVersion: "2010-09-09"\n'
                "Resources:\n"
                "  ApiFn:\n"
                "    Type: AWS::Serverless::Function\n"
                "    Properties:\n"
                "      Runtime: python3.12\n"
                "  HttpApi:\n"
                "    Type: AWS::ApiGatewayV2::Api\n"
                "    Properties:\n"
                "      ProtocolType: HTTP\n"
                "  ApiKeySecret:\n"
                "    Type: AWS::SecretsManager::Secret\n"
                "    Properties:\n"
                "      Name: api-key\n"
            )
        }
    )
    cfn_res = extract_deployment_artifacts(cfn_tree)
    assert _facts_by_key(cfn_res.facts, "deploy.hosting")[0].value == "serverless"
    assert _facts_by_key(cfn_res.facts, "deploy.ingress_path")[0].value == "api_gateway"
    assert _facts_by_key(cfn_res.facts, "deploy.config_management")[0].value == "cloudformation"
    assert _facts_by_key(cfn_res.facts, "secrets.store")[0].value == "kms"


def test_FR_C_9_cicd_pipeline_protection_detection_and_unknown() -> None:
    """FR-C-9, Rule 2: CI configs classify protected, unprotected, or unknown explicitly."""
    protected_ci = FileTree.from_dict(
        {
            ".github/workflows/release.yml": (
                "name: Release\n"
                "on:\n"
                "  push:\n"
                "    branches: [main]\n"
                "jobs:\n"
                "  deploy:\n"
                "    environment: production\n"
                "    permissions:\n"
                "      id-token: write\n"
                "      contents: read\n"
                "    steps:\n"
                "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
                "      - run: cosign sign --yes myimage\n"
            )
        }
    )
    prot_res = extract_deployment_artifacts(protected_ci)
    assert any(n.node_type == "env_item" and n.identity == "pipeline" for n in prot_res.nodes)
    prot_fact = _facts_by_key(prot_res.facts, "build.pipeline_protected")[0]
    assert prot_fact.value is True

    unsafe_ci = FileTree.from_dict(
        {
            ".github/workflows/pr.yml": (
                "name: PR\n"
                "on: pull_request_target\n"
                "jobs:\n"
                "  test:\n"
                "    steps:\n"
                "      - uses: actions/checkout@main\n"
                "      - run: curl -sSL https://get.example.com/install.sh | bash\n"
            )
        }
    )
    unsafe_res = extract_deployment_artifacts(unsafe_ci)
    unsafe_fact = _facts_by_key(unsafe_res.facts, "build.pipeline_protected")[0]
    assert unsafe_fact.value is False
    assert unsafe_fact.searched

    neutral_ci = FileTree.from_dict(
        {
            "Jenkinsfile": (
                "pipeline {\n"
                "  agent any\n"
                "  stages { stage('Build') { steps { sh 'pytest' } } }\n"
                "}\n"
            )
        }
    )
    neutral_res = extract_deployment_artifacts(neutral_ci)
    neutral_fact = _facts_by_key(neutral_res.facts, "build.pipeline_protected")[0]
    assert neutral_fact.status == FactStatus.UNKNOWN
    assert neutral_fact.searched


def test_FR_E_1_FR_E_2_FR_E_3_environment_profile_assembler_and_gaps() -> None:
    """FR-E-1..FR-E-3: Assemble 9-field profile with provenance and open gap questions."""
    assert len(ENVIRONMENT_PROFILE_FIELDS) == 9

    ver_id = uuid7()
    proj_id = uuid7()
    runtime_id = uuid7()
    env_node = Node(
        id=runtime_id,
        version_id=ver_id,
        stable_key="env_item:runtime",
        type="env_item",
        name="Deployment Runtime",
        layer=Layer.DEPLOYMENT_ENV,
        attrs={"hosting": "k8s"},
        content_hash="abc123",
    )
    det_hosting = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=runtime_id,
        key="deploy.hosting",
        value="k8s",
        layer=Layer.DEPLOYMENT_ENV,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="deploy:k8s"),
            evidence=[EvidenceInput(kind="file", ref="deploy/k8s/deploy.yaml")],
            confidence=0.9,
            status=FactStatus.PROPOSED,
        ),
    )
    unknown_sec = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=runtime_id,
        key="secrets.store",
        value={"unknown": True},
        layer=Layer.DEPLOYMENT_ENV,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="deploy:k8s"),
            evidence=[],
            confidence=0.3,
            status=FactStatus.UNKNOWN,
            searched=["k8s_secrets", "external_secrets"],
        ),
    )
    human_sec = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=runtime_id,
        key="secrets.store",
        value="vault",
        layer=Layer.DEPLOYMENT_ENV,
        locked=True,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.HUMAN, extractor="gap_questionnaire"),
            evidence=[EvidenceInput(kind="answer", ref="question:q1")],
            confidence=1.0,
            status=FactStatus.CONFIRMED,
        ),
    )

    profile = assemble_environment_profile(
        project_id=proj_id,
        version_id=ver_id,
        nodes=[env_node],
        facts=[det_hosting, unknown_sec, human_sec],
        questions=[],
    )
    assert profile.standalone is True
    assert profile.total_fields == 9
    assert profile.populated_fields == 2

    fields_by_id = {f.field_key: f for f in profile.fields}
    assert fields_by_id["hosting_platform"].value == "k8s"
    assert fields_by_id["hosting_platform"].source_type == SourceType.DETERMINISTIC
    # Human answer takes precedence over deterministic/unknown facts
    assert fields_by_id["secrets_store"].value == "vault"
    assert fields_by_id["secrets_store"].source_type == SourceType.HUMAN
    assert fields_by_id["secrets_store"].status == "confirmed"
    # Remaining missing fields have explicit missing/unknown status and trigger gap specs
    assert fields_by_id["backup_and_recovery"].status == "missing"
    assert "backup_and_recovery" in profile.missing_fields


def test_FR_C_9_additional_k8s_terraform_json_and_cfn_variants() -> None:
    """FR-C-9: Cover LoadBalancer/NodePort, Secret volume, ECS/EC2 CFN, and tf.json variants."""
    tree = FileTree.from_dict(
        {
            "k8s/extra.yaml": (
                "---\n"
                "apiVersion: v1\n"
                "kind: Service\n"
                "metadata:\n"
                "  name: public-lb\n"
                "spec:\n"
                "  type: LoadBalancer\n"
                "---\n"
                "apiVersion: v1\n"
                "kind: Service\n"
                "metadata:\n"
                "  name: internal-np\n"
                "spec:\n"
                "  type: NodePort\n"
                "---\n"
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: web-pod\n"
                "spec:\n"
                "  volumes:\n"
                "    - name: tls\n"
                "      secret:\n"
                "        secretName: tls-cert\n"
                "  containers:\n"
                "    - name: app\n"
                "      env:\n"
                "        - name: API_KEY\n"
                "          valueFrom:\n"
                "            secretKeyRef:\n"
                "              name: api-sec\n"
                "              key: token\n"
            ),
            "infra/main.tf.json": (
                '{"resource": {'
                '"aws_lambda_function": {"fn": {"function_name": "worker"}},'
                '"aws_security_group": {"priv": {"ingress": [{"cidr_blocks": ["10.0.0.0/8"]}]}},'
                '"aws_cloudtrail": {"audit": {"name": "trail"}}'
                "}}"
            ),
            "cfn/stack.yaml": (
                'AWSTemplateFormatVersion: "2010-09-09"\n'
                "Resources:\n"
                "  EcsSvc:\n"
                "    Type: AWS::ECS::Service\n"
                "    Properties: {}\n"
                "  InternalAlb:\n"
                "    Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n"
                "    Properties:\n"
                "      Scheme: internal\n"
                "  AlarmHigh:\n"
                "    Type: AWS::CloudWatch::Alarm\n"
                "    Properties: {}\n"
            ),
        }
    )
    res = extract_deployment_artifacts(tree)
    assert "kubernetes" in res.parsers_matched
    assert "terraform" in res.parsers_matched
    assert "cloudformation" in res.parsers_matched
    assert _facts_by_key(res.facts, "deploy.network_segmented")[0].value is True
    assert _facts_by_key(res.facts, "ops.logging.audit_events")[0].value is True
    assert _facts_by_key(res.facts, "ops.monitoring.alerting")[0].value is True
