"""Tests for Pydantic data models."""

import pytest
from threat_modeling_mcp_server.models.models import (
    BusinessContext,
    Assumption,
    IndustrySector,
    DataSensitivity,
    DeploymentModel,
    ComplianceFramework,
    ComponentType,
    StrideCategory,
    RiskLevel,
)
from threat_modeling_mcp_server.models.architecture_models import (
    Component,
    Connection,
    DataStore,
)
from threat_modeling_mcp_server.models.threat_models import (
    Threat,
    Mitigation,
    MitigationLink,
    ThreatModel,
)
from threat_modeling_mcp_server.validation.enum_validator import (
    validate_enum,
    get_valid_values,
    format_enum_error,
)


class TestBusinessContext:
    """Tests for BusinessContext model."""

    def test_default_business_context(self):
        ctx = BusinessContext()
        assert ctx.description == ""
        assert ctx.industry is None
        assert ctx.data_sensitivity is None
        assert ctx.deployment_model is None
        assert ctx.compliance_frameworks == []
        assert ctx.user_count is None
        assert ctx.geographic_scope is None
        assert ctx.critical_assets == []

    def test_full_business_context(self):
        ctx = BusinessContext(
            description="E-commerce platform",
            industry=IndustrySector.RETAIL,
            data_sensitivity=DataSensitivity.CONFIDENTIAL,
            deployment_model=DeploymentModel.CLOUD_PUBLIC,
            compliance_frameworks=[ComplianceFramework.GDPR, ComplianceFramework.PCI_DSS],
            user_count="100,000",
            geographic_scope="EU",
            critical_assets=["Customer PII", "Payment data"],
        )
        assert ctx.description == "E-commerce platform"
        assert ctx.industry == IndustrySector.RETAIL
        assert ctx.data_sensitivity == DataSensitivity.CONFIDENTIAL
        assert len(ctx.compliance_frameworks) == 2
        assert len(ctx.critical_assets) == 2


class TestAssumption:
    """Tests for Assumption model."""

    def test_create_assumption(self):
        a = Assumption(id="A-001", description="System uses HTTPS")
        assert a.id == "A-001"
        assert a.description == "System uses HTTPS"
        assert a.category == "general"
        assert a.impact is None
        assert a.validated is False

    def test_assumption_with_all_fields(self):
        a = Assumption(
            id="A-002",
            description="Database is encrypted",
            category="technical",
            impact="Data exposure if wrong",
            validated=True,
        )
        assert a.category == "technical"
        assert a.validated is True


class TestArchitectureModels:
    """Tests for architecture models."""

    def test_create_component(self):
        comp = Component(
            id="comp-001",
            name="API Gateway",
            type=ComponentType.API,
            technology="Kong",
            exposed_externally=True,
        )
        assert comp.id == "comp-001"
        assert comp.type == ComponentType.API
        assert comp.exposed_externally is True
        assert comp.authentication_required is True

    def test_create_connection(self):
        conn = Connection(
            id="conn-001",
            source_id="comp-001",
            target_id="comp-002",
            protocol="gRPC",
            encrypted=True,
            authentication="mTLS",
        )
        assert conn.protocol == "gRPC"
        assert conn.authentication == "mTLS"

    def test_create_data_store(self):
        ds = DataStore(
            id="ds-001",
            name="User Database",
            type="database",
            encrypted_at_rest=True,
            data_classification="confidential",
        )
        assert ds.name == "User Database"
        assert ds.encrypted_at_rest is True


class TestThreatModels:
    """Tests for threat models."""

    def test_create_threat(self):
        threat = Threat(
            id="T-001",
            title="SQL Injection",
            stride_category=StrideCategory.TAMPERING,
            risk_level=RiskLevel.HIGH,
        )
        assert threat.stride_category == StrideCategory.TAMPERING
        assert threat.risk_level == RiskLevel.HIGH
        assert threat.mitigated is False

    def test_create_mitigation(self):
        m = Mitigation(
            id="M-001",
            title="Parameterized Queries",
            content="Use parameterized queries for all database access",
            priority=RiskLevel.HIGH,
            status="proposed",
        )
        assert m.priority == RiskLevel.HIGH
        assert m.status == "proposed"

    def test_mitigation_link(self):
        link = MitigationLink(mitigation_id="M-001", threat_id="T-001")
        assert link.mitigation_id == "M-001"
        assert link.threat_id == "T-001"

    def test_threat_model_export(self):
        model = ThreatModel(
            name="Test Model",
            threats=[
                Threat(id="T-001", title="Test", stride_category=StrideCategory.SPOOFING)
            ],
        )
        assert model.name == "Test Model"
        assert len(model.threats) == 1
        assert model.threats[0].id == "T-001"


class TestEnumValidator:
    """Tests for enum validation utility."""

    def test_exact_match(self):
        result = validate_enum("technology", IndustrySector, "industry")
        assert result == IndustrySector.TECHNOLOGY

    def test_case_insensitive_match(self):
        result = validate_enum("TECHNOLOGY", IndustrySector, "industry")
        assert result == IndustrySector.TECHNOLOGY

    def test_name_match(self):
        result = validate_enum("FINANCE", IndustrySector, "industry")
        assert result == IndustrySector.FINANCE

    def test_invalid_value(self):
        result = validate_enum("invalid_value", IndustrySector, "industry")
        assert result is None

    def test_normalized_match(self):
        result = validate_enum("cloud-public", DeploymentModel, "deployment")
        assert result == DeploymentModel.CLOUD_PUBLIC

    def test_get_valid_values(self):
        values = get_valid_values(RiskLevel)
        assert "critical" in values
        assert "high" in values
        assert len(values) == 5

    def test_format_enum_error(self):
        error = format_enum_error("bad", RiskLevel, "risk")
        assert "Invalid risk" in error
        assert "bad" in error
