"""Business Context Manager — manages the business context for threat modeling.

The business context defines what system is being analyzed, its industry,
data sensitivity, deployment model, and compliance requirements.
"""

from typing import Optional, List
from loguru import logger

from threat_modeling_mcp_server.models.models import (
    BusinessContext,
    IndustrySector,
    DataSensitivity,
    DeploymentModel,
    ComplianceFramework,
)
from threat_modeling_mcp_server.validation.enum_validator import validate_enum

# Global state
business_context: BusinessContext = BusinessContext()


def register_tools(mcp):
    """Register business context tools with the MCP server."""

    @mcp.tool()
    async def set_business_context(
        description: Optional[str] = None,
        industry: Optional[str] = None,
        data_sensitivity: Optional[str] = None,
        deployment_model: Optional[str] = None,
        compliance_frameworks: Optional[List[str]] = None,
        user_count: Optional[str] = None,
        geographic_scope: Optional[str] = None,
        critical_assets: Optional[List[str]] = None,
    ) -> str:
        """Set or update the business context for the threat model.

        This is typically the first step in threat modeling. Define what system
        you're analyzing and its business characteristics.

        Args:
            description: Description of the system being threat modeled
            industry: Industry sector — technology, finance, healthcare, retail,
                      travel, government, education, manufacturing, energy,
                      telecommunications, other
            data_sensitivity: Data sensitivity level — public, internal,
                              confidential, restricted, top_secret
            deployment_model: Deployment model — on_premise, cloud_public,
                              cloud_private, hybrid, multi_cloud, edge
            compliance_frameworks: List of compliance frameworks — gdpr, pci_dss,
                                   hipaa, soc2, iso27001, nist, sox, ccpa, none
            user_count: Approximate number of users (e.g., "10,000", "1M+")
            geographic_scope: Geographic scope (e.g., "EU", "Global", "US only")
            critical_assets: List of critical assets to protect

        Returns:
            Confirmation with the current business context
        """
        global business_context

        if description is not None:
            business_context.description = description
        if industry is not None:
            validated = validate_enum(industry, IndustrySector, "industry")
            if validated is None:
                return f"❌ Invalid industry: '{industry}'. Valid options: {[e.value for e in IndustrySector]}"
            business_context.industry = validated
        if data_sensitivity is not None:
            validated = validate_enum(data_sensitivity, DataSensitivity, "data_sensitivity")
            if validated is None:
                return f"❌ Invalid data_sensitivity: '{data_sensitivity}'. Valid options: {[e.value for e in DataSensitivity]}"
            business_context.data_sensitivity = validated
        if deployment_model is not None:
            validated = validate_enum(deployment_model, DeploymentModel, "deployment_model")
            if validated is None:
                return f"❌ Invalid deployment_model: '{deployment_model}'. Valid options: {[e.value for e in DeploymentModel]}"
            business_context.deployment_model = validated
        if compliance_frameworks is not None:
            validated_frameworks = []
            for fw in compliance_frameworks:
                validated = validate_enum(fw, ComplianceFramework, "compliance_framework")
                if validated is None:
                    return f"❌ Invalid compliance framework: '{fw}'. Valid options: {[e.value for e in ComplianceFramework]}"
                validated_frameworks.append(validated)
            business_context.compliance_frameworks = validated_frameworks
        if user_count is not None:
            business_context.user_count = user_count
        if geographic_scope is not None:
            business_context.geographic_scope = geographic_scope
        if critical_assets is not None:
            business_context.critical_assets = critical_assets

        logger.info("Business context updated")

        return _format_business_context()

    @mcp.tool()
    async def get_business_context() -> str:
        """Get the current business context.

        Returns:
            The current business context details
        """
        if not business_context.description:
            return "⚠️ Business context not set. Use `set_business_context` to define it."
        return _format_business_context()

    @mcp.tool()
    async def clear_business_context() -> str:
        """Clear the business context and start fresh.

        Returns:
            Confirmation that context was cleared
        """
        global business_context
        business_context = BusinessContext()
        logger.info("Business context cleared")
        return "✅ Business context cleared. Use `set_business_context` to define a new context."

    @mcp.tool()
    async def validate_business_context_completeness() -> str:
        """Validate that the business context has all recommended fields filled.

        Returns:
            A completeness report showing which fields are set and which are missing
        """
        fields = {
            "Description": bool(business_context.description),
            "Industry": business_context.industry is not None,
            "Data Sensitivity": business_context.data_sensitivity is not None,
            "Deployment Model": business_context.deployment_model is not None,
            "Compliance Frameworks": len(business_context.compliance_frameworks) > 0,
            "User Count": business_context.user_count is not None,
            "Geographic Scope": business_context.geographic_scope is not None,
            "Critical Assets": len(business_context.critical_assets) > 0,
        }

        total = len(fields)
        filled = sum(1 for v in fields.values() if v)
        score = (filled / total) * 100

        result = "# Business Context Completeness\n\n"
        result += f"**Score: {score:.0f}%** ({filled}/{total} fields)\n\n"
        result += "| Field | Status |\n"
        result += "|-------|--------|\n"

        for field, is_set in fields.items():
            status = "✅ Set" if is_set else "❌ Missing"
            result += f"| {field} | {status} |\n"

        if score < 100:
            result += "\n⚠️ Consider filling in missing fields for a more complete threat model."
        else:
            result += "\n✅ Business context is complete!"

        return result

    @mcp.tool()
    async def get_business_context_features() -> str:
        """Get derived security features based on the business context.

        Analyzes the business context and returns recommended security
        considerations based on industry, data sensitivity, and compliance.

        Returns:
            Recommended security features based on the current context
        """
        if not business_context.description:
            return "⚠️ Business context not set. Use `set_business_context` first."

        result = "# Security Features Based on Business Context\n\n"

        # Industry-specific recommendations
        if business_context.industry:
            result += f"## Industry: {business_context.industry.value}\n\n"
            industry_features = _get_industry_features(business_context.industry)
            for feature in industry_features:
                result += f"- {feature}\n"
            result += "\n"

        # Data sensitivity recommendations
        if business_context.data_sensitivity:
            result += f"## Data Sensitivity: {business_context.data_sensitivity.value}\n\n"
            sensitivity_features = _get_sensitivity_features(business_context.data_sensitivity)
            for feature in sensitivity_features:
                result += f"- {feature}\n"
            result += "\n"

        # Compliance recommendations
        if business_context.compliance_frameworks:
            result += "## Compliance Requirements\n\n"
            for fw in business_context.compliance_frameworks:
                features = _get_compliance_features(fw)
                result += f"### {fw.value.upper()}\n"
                for feature in features:
                    result += f"- {feature}\n"
                result += "\n"

        return result


def _format_business_context() -> str:
    """Format the business context for display."""
    ctx = business_context
    frameworks = ", ".join(f.value for f in ctx.compliance_frameworks) if ctx.compliance_frameworks else "None"
    assets = ", ".join(ctx.critical_assets) if ctx.critical_assets else "None"

    return (
        f"# Business Context\n\n"
        f"- **Description:** {ctx.description or 'Not set'}\n"
        f"- **Industry:** {ctx.industry.value if ctx.industry else 'Not set'}\n"
        f"- **Data Sensitivity:** {ctx.data_sensitivity.value if ctx.data_sensitivity else 'Not set'}\n"
        f"- **Deployment Model:** {ctx.deployment_model.value if ctx.deployment_model else 'Not set'}\n"
        f"- **Compliance:** {frameworks}\n"
        f"- **User Count:** {ctx.user_count or 'Not set'}\n"
        f"- **Geographic Scope:** {ctx.geographic_scope or 'Not set'}\n"
        f"- **Critical Assets:** {assets}\n"
    )


def _get_industry_features(industry: IndustrySector) -> List[str]:
    """Get security features relevant to an industry."""
    features_map = {
        IndustrySector.FINANCE: [
            "PCI-DSS compliance for payment data",
            "Strong authentication (MFA mandatory)",
            "Transaction integrity and non-repudiation",
            "Fraud detection and monitoring",
            "Data residency requirements",
        ],
        IndustrySector.HEALTHCARE: [
            "HIPAA compliance for PHI",
            "Encryption of health records at rest and in transit",
            "Audit trails for all data access",
            "Patient consent management",
            "Minimum necessary access principle",
        ],
        IndustrySector.TECHNOLOGY: [
            "Secure SDLC practices",
            "API security and rate limiting",
            "Supply chain security (dependencies)",
            "Secrets management",
            "Container and cloud security",
        ],
        IndustrySector.RETAIL: [
            "PCI-DSS for payment processing",
            "Customer PII protection",
            "Inventory system integrity",
            "E-commerce fraud prevention",
            "Third-party integration security",
        ],
        IndustrySector.TRAVEL: [
            "PCI-DSS for booking payments",
            "PII protection (passport, personal data)",
            "High availability requirements",
            "Third-party GDS/API security",
            "GDPR compliance for EU travelers",
        ],
    }
    return features_map.get(industry, [
        "Standard security controls",
        "Access control and authentication",
        "Data encryption",
        "Logging and monitoring",
        "Incident response planning",
    ])


def _get_sensitivity_features(sensitivity: DataSensitivity) -> List[str]:
    """Get security features based on data sensitivity."""
    features_map = {
        DataSensitivity.PUBLIC: [
            "Integrity protection (prevent tampering)",
            "Availability assurance",
        ],
        DataSensitivity.INTERNAL: [
            "Access control (authenticated users only)",
            "Basic encryption in transit",
            "Audit logging",
        ],
        DataSensitivity.CONFIDENTIAL: [
            "Strong encryption at rest (AES-256)",
            "TLS 1.2+ in transit",
            "Role-based access control",
            "Comprehensive audit logging",
            "Data loss prevention (DLP)",
        ],
        DataSensitivity.RESTRICTED: [
            "Hardware security modules (HSM) for key management",
            "Multi-factor authentication required",
            "Network segmentation and isolation",
            "Real-time monitoring and alerting",
            "Data masking and tokenization",
            "Privileged access management (PAM)",
        ],
        DataSensitivity.TOP_SECRET: [
            "Air-gapped or isolated networks",
            "Hardware-based encryption",
            "Biometric authentication",
            "Continuous monitoring with SOC",
            "Zero-trust architecture",
            "Formal security clearance required",
        ],
    }
    return features_map.get(sensitivity, ["Standard security controls"])


def _get_compliance_features(framework: ComplianceFramework) -> List[str]:
    """Get security features required by a compliance framework."""
    features_map = {
        ComplianceFramework.GDPR: [
            "Data subject rights (access, deletion, portability)",
            "Privacy by design and default",
            "Data Protection Impact Assessment (DPIA)",
            "72-hour breach notification",
            "Lawful basis for processing",
        ],
        ComplianceFramework.PCI_DSS: [
            "Cardholder data encryption",
            "Network segmentation",
            "Vulnerability management program",
            "Access control measures",
            "Regular security testing",
        ],
        ComplianceFramework.HIPAA: [
            "PHI encryption and access controls",
            "Business Associate Agreements",
            "Security risk assessment",
            "Workforce training",
            "Incident response procedures",
        ],
        ComplianceFramework.SOC2: [
            "Security, availability, processing integrity",
            "Confidentiality and privacy controls",
            "Continuous monitoring",
            "Change management",
            "Vendor management",
        ],
        ComplianceFramework.ISO27001: [
            "Information Security Management System (ISMS)",
            "Risk assessment and treatment",
            "Statement of Applicability",
            "Internal audits",
            "Management review",
        ],
        ComplianceFramework.NIST: [
            "Identify, Protect, Detect, Respond, Recover",
            "Risk management framework",
            "Continuous monitoring",
            "Supply chain risk management",
            "Security assessment and authorization",
        ],
    }
    return features_map.get(framework, ["Framework-specific controls required"])
