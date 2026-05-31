"""Threat Generator — manages threats, mitigations, and their links.

This is the core of STRIDE threat modeling. Threats are identified,
mitigations are planned, and links connect them for traceability.
"""

import json
from typing import Dict, List, Optional
from loguru import logger

from threat_modeling_mcp_server.models.models import StrideCategory, RiskLevel
from threat_modeling_mcp_server.models.threat_models import (
    Threat, Mitigation, MitigationLink, ThreatModel,
)
from threat_modeling_mcp_server.validation.enum_validator import validate_enum

# Global state
threats: Dict[str, Threat] = {}
mitigations: Dict[str, Mitigation] = {}
mitigation_links: List[MitigationLink] = []


def register_tools(mcp):
    """Register threat generator tools with the MCP server."""

    # ─── Threat Tools ───────────────────────────────────────────────────────────

    @mcp.tool()
    async def add_threat(
        id: str,
        title: str,
        stride_category: str,
        description: str = "",
        threatAction: str = "",
        threatImpact: str = "",
        statement: Optional[str] = None,
        target_component: Optional[str] = None,
        risk_level: str = "medium",
        likelihood: str = "medium",
        impact: str = "medium",
        cwe_id: Optional[str] = None,
    ) -> str:
        """Add a threat to the threat model.

        Threats are identified using STRIDE methodology. Each threat should
        target a specific component or connection and have a clear statement.

        Args:
            id: Unique identifier (e.g., "T-001")
            title: Short threat title
            stride_category: STRIDE category — spoofing, tampering, repudiation,
                             information_disclosure, denial_of_service,
                             elevation_of_privilege
            description: Detailed threat description
            threatAction: What the attacker does
            threatImpact: What happens if the threat is realized
            statement: Full threat statement (optional)
            target_component: Component ID being targeted
            risk_level: Overall risk — critical, high, medium, low, minimal
            likelihood: Likelihood — critical, high, medium, low, minimal
            impact: Impact — critical, high, medium, low, minimal
            cwe_id: CWE identifier if applicable (e.g., "CWE-89")

        Returns:
            Confirmation with threat details
        """
        if id in threats:
            return f"❌ Threat '{id}' already exists. Use update_threat to modify."

        validated_stride = validate_enum(stride_category, StrideCategory, "STRIDE category")
        if validated_stride is None:
            return f"❌ Invalid STRIDE category: '{stride_category}'. Valid: {[e.value for e in StrideCategory]}"

        validated_risk = validate_enum(risk_level, RiskLevel, "risk level")
        if validated_risk is None:
            return f"❌ Invalid risk_level: '{risk_level}'. Valid: {[e.value for e in RiskLevel]}"

        validated_likelihood = validate_enum(likelihood, RiskLevel, "likelihood")
        if validated_likelihood is None:
            return f"❌ Invalid likelihood: '{likelihood}'. Valid: {[e.value for e in RiskLevel]}"

        validated_impact = validate_enum(impact, RiskLevel, "impact")
        if validated_impact is None:
            return f"❌ Invalid impact: '{impact}'. Valid: {[e.value for e in RiskLevel]}"

        threat = Threat(
            id=id, title=title, stride_category=validated_stride,
            description=description, threatAction=threatAction,
            threatImpact=threatImpact, statement=statement,
            target_component=target_component, risk_level=validated_risk,
            likelihood=validated_likelihood, impact=validated_impact,
            cwe_id=cwe_id,
        )
        threats[id] = threat
        logger.info(f"Added threat: {id} ({title})")

        return (
            f"✅ Threat added:\n"
            f"- **ID:** {id}\n"
            f"- **Title:** {title}\n"
            f"- **STRIDE:** {validated_stride.value}\n"
            f"- **Risk:** {validated_risk.value}\n"
            f"- **Target:** {target_component or 'General'}\n"
            f"- **CWE:** {cwe_id or 'N/A'}\n"
            f"\nTotal threats: {len(threats)}"
        )

    @mcp.tool()
    async def update_threat(
        id: str,
        title: Optional[str] = None,
        stride_category: Optional[str] = None,
        description: Optional[str] = None,
        threatAction: Optional[str] = None,
        threatImpact: Optional[str] = None,
        statement: Optional[str] = None,
        target_component: Optional[str] = None,
        risk_level: Optional[str] = None,
        likelihood: Optional[str] = None,
        impact: Optional[str] = None,
        cwe_id: Optional[str] = None,
        mitigated: Optional[bool] = None,
    ) -> str:
        """Update an existing threat.

        Args:
            id: Threat ID to update
            title: New title (optional)
            stride_category: New STRIDE category (optional)
            description: New description (optional)
            threatAction: New threat action (optional)
            threatImpact: New threat impact (optional)
            statement: New statement (optional)
            target_component: New target component (optional)
            risk_level: New risk level (optional)
            likelihood: New likelihood (optional)
            impact: New impact (optional)
            cwe_id: New CWE ID (optional)
            mitigated: Whether threat is mitigated (optional)

        Returns:
            Confirmation with updated details
        """
        if id not in threats:
            return f"❌ Threat '{id}' not found. Available: {list(threats.keys())}"

        t = threats[id]
        if title is not None:
            t.title = title
        if stride_category is not None:
            validated = validate_enum(stride_category, StrideCategory, "STRIDE category")
            if validated is None:
                return f"❌ Invalid STRIDE category: '{stride_category}'"
            t.stride_category = validated
        if description is not None:
            t.description = description
        if threatAction is not None:
            t.threatAction = threatAction
        if threatImpact is not None:
            t.threatImpact = threatImpact
        if statement is not None:
            t.statement = statement
        if target_component is not None:
            t.target_component = target_component
        if risk_level is not None:
            validated = validate_enum(risk_level, RiskLevel, "risk level")
            if validated is None:
                return f"❌ Invalid risk_level: '{risk_level}'"
            t.risk_level = validated
        if likelihood is not None:
            validated = validate_enum(likelihood, RiskLevel, "likelihood")
            if validated is None:
                return f"❌ Invalid likelihood: '{likelihood}'"
            t.likelihood = validated
        if impact is not None:
            validated = validate_enum(impact, RiskLevel, "impact")
            if validated is None:
                return f"❌ Invalid impact: '{impact}'"
            t.impact = validated
        if cwe_id is not None:
            t.cwe_id = cwe_id
        if mitigated is not None:
            t.mitigated = mitigated

        threats[id] = t
        logger.info(f"Updated threat: {id}")
        return f"✅ Threat '{id}' updated successfully."

    @mcp.tool()
    async def list_threats() -> str:
        """List all threats in the threat model.

        Returns:
            Markdown table of all threats
        """
        if not threats:
            return "No threats identified. Use `add_threat` to register threats."

        result = "# Threats\n\n"
        result += "| ID | Title | STRIDE | Risk | Mitigated |\n"
        result += "|----|-------|--------|------|----------|\n"

        for t in threats.values():
            mitigated = "✅" if t.mitigated else "❌"
            result += f"| {t.id} | {t.title} | {t.stride_category.value} | {t.risk_level.value} | {mitigated} |\n"

        result += f"\n**Total:** {len(threats)} threats"
        unmitigated = sum(1 for t in threats.values() if not t.mitigated)
        if unmitigated:
            result += f" ({unmitigated} unmitigated)"

        return result

    @mcp.tool()
    async def get_threat(id: str) -> str:
        """Get full details of a specific threat.

        Args:
            id: Threat ID to retrieve

        Returns:
            Full threat details
        """
        if id not in threats:
            return f"❌ Threat '{id}' not found. Available: {list(threats.keys())}"

        t = threats[id]
        linked_mitigations = [
            link.mitigation_id for link in mitigation_links if link.threat_id == id
        ]

        return (
            f"# Threat: {t.id}\n\n"
            f"- **Title:** {t.title}\n"
            f"- **STRIDE Category:** {t.stride_category.value}\n"
            f"- **Description:** {t.description}\n"
            f"- **Threat Action:** {t.threatAction}\n"
            f"- **Threat Impact:** {t.threatImpact}\n"
            f"- **Statement:** {t.statement or 'N/A'}\n"
            f"- **Target Component:** {t.target_component or 'General'}\n"
            f"- **Risk Level:** {t.risk_level.value}\n"
            f"- **Likelihood:** {t.likelihood.value}\n"
            f"- **Impact:** {t.impact.value}\n"
            f"- **CWE:** {t.cwe_id or 'N/A'}\n"
            f"- **Mitigated:** {'Yes ✅' if t.mitigated else 'No ❌'}\n"
            f"- **Linked Mitigations:** {', '.join(linked_mitigations) if linked_mitigations else 'None'}\n"
        )

    @mcp.tool()
    async def delete_threat(id: str) -> str:
        """Delete a threat from the model.

        Args:
            id: Threat ID to delete

        Returns:
            Confirmation of deletion
        """
        global mitigation_links
        if id not in threats:
            return f"❌ Threat '{id}' not found. Available: {list(threats.keys())}"

        del threats[id]
        # Remove associated links
        mitigation_links = [link for link in mitigation_links if link.threat_id != id]
        logger.info(f"Deleted threat: {id}")
        return f"✅ Threat '{id}' deleted. Remaining: {len(threats)}"

    # ─── Mitigation Tools ───────────────────────────────────────────────────────

    @mcp.tool()
    async def add_mitigation(
        id: str,
        title: str,
        content: str = "",
        implementation_details: Optional[str] = None,
        priority: str = "medium",
        status: str = "proposed",
        assigned_to: Optional[str] = None,
    ) -> str:
        """Add a mitigation control.

        Mitigations are security controls that address one or more threats.
        After adding, use `link_mitigation_to_threat` to connect them.

        Args:
            id: Unique identifier (e.g., "M-001")
            title: Mitigation title
            content: Detailed mitigation description
            implementation_details: How to implement this control
            priority: Priority — critical, high, medium, low, minimal
            status: Status — proposed, in_progress, implemented, verified
            assigned_to: Team or person responsible

        Returns:
            Confirmation with mitigation details
        """
        if id in mitigations:
            return f"❌ Mitigation '{id}' already exists. Use update_mitigation to modify."

        validated_priority = validate_enum(priority, RiskLevel, "priority")
        if validated_priority is None:
            return f"❌ Invalid priority: '{priority}'. Valid: {[e.value for e in RiskLevel]}"

        mitigation = Mitigation(
            id=id, title=title, content=content,
            implementation_details=implementation_details,
            priority=validated_priority, status=status,
            assigned_to=assigned_to,
        )
        mitigations[id] = mitigation
        logger.info(f"Added mitigation: {id} ({title})")

        return (
            f"✅ Mitigation added:\n"
            f"- **ID:** {id}\n"
            f"- **Title:** {title}\n"
            f"- **Priority:** {validated_priority.value}\n"
            f"- **Status:** {status}\n"
            f"- **Assigned to:** {assigned_to or 'Unassigned'}\n"
            f"\nTotal mitigations: {len(mitigations)}"
        )

    @mcp.tool()
    async def update_mitigation(
        id: str,
        title: Optional[str] = None,
        content: Optional[str] = None,
        implementation_details: Optional[str] = None,
        priority: Optional[str] = None,
        status: Optional[str] = None,
        assigned_to: Optional[str] = None,
    ) -> str:
        """Update an existing mitigation.

        Args:
            id: Mitigation ID to update
            title: New title (optional)
            content: New content (optional)
            implementation_details: New implementation details (optional)
            priority: New priority (optional)
            status: New status (optional)
            assigned_to: New assignee (optional)

        Returns:
            Confirmation with updated details
        """
        if id not in mitigations:
            return f"❌ Mitigation '{id}' not found. Available: {list(mitigations.keys())}"

        m = mitigations[id]
        if title is not None:
            m.title = title
        if content is not None:
            m.content = content
        if implementation_details is not None:
            m.implementation_details = implementation_details
        if priority is not None:
            validated = validate_enum(priority, RiskLevel, "priority")
            if validated is None:
                return f"❌ Invalid priority: '{priority}'"
            m.priority = validated
        if status is not None:
            m.status = status
        if assigned_to is not None:
            m.assigned_to = assigned_to

        mitigations[id] = m
        logger.info(f"Updated mitigation: {id}")
        return f"✅ Mitigation '{id}' updated successfully."

    @mcp.tool()
    async def list_mitigations() -> str:
        """List all mitigations.

        Returns:
            Markdown table of all mitigations
        """
        if not mitigations:
            return "No mitigations defined. Use `add_mitigation` to create controls."

        result = "# Mitigations\n\n"
        result += "| ID | Title | Priority | Status | Assigned |\n"
        result += "|----|-------|----------|--------|----------|\n"

        for m in mitigations.values():
            result += f"| {m.id} | {m.title} | {m.priority.value} | {m.status} | {m.assigned_to or '-'} |\n"

        result += f"\n**Total:** {len(mitigations)} mitigations"
        return result

    @mcp.tool()
    async def delete_mitigation(id: str) -> str:
        """Delete a mitigation.

        Args:
            id: Mitigation ID to delete

        Returns:
            Confirmation of deletion
        """
        global mitigation_links
        if id not in mitigations:
            return f"❌ Mitigation '{id}' not found. Available: {list(mitigations.keys())}"

        del mitigations[id]
        mitigation_links = [link for link in mitigation_links if link.mitigation_id != id]
        logger.info(f"Deleted mitigation: {id}")
        return f"✅ Mitigation '{id}' deleted. Remaining: {len(mitigations)}"

    @mcp.tool()
    async def link_mitigation_to_threat(
        mitigation_id: str,
        threat_id: str,
    ) -> str:
        """Link a mitigation to a threat it addresses.

        Creates a traceability link between a mitigation control and the
        threat it helps address.

        Args:
            mitigation_id: The mitigation ID
            threat_id: The threat ID

        Returns:
            Confirmation of the link
        """
        if mitigation_id not in mitigations:
            return f"❌ Mitigation '{mitigation_id}' not found."
        if threat_id not in threats:
            return f"❌ Threat '{threat_id}' not found."

        # Check for duplicate
        for link in mitigation_links:
            if link.mitigation_id == mitigation_id and link.threat_id == threat_id:
                return f"⚠️ Link already exists: {mitigation_id} → {threat_id}"

        mitigation_links.append(MitigationLink(
            mitigation_id=mitigation_id,
            threat_id=threat_id,
        ))
        logger.info(f"Linked mitigation {mitigation_id} to threat {threat_id}")

        return (
            f"✅ Linked: {mitigation_id} → {threat_id}\n"
            f"Total links: {len(mitigation_links)}"
        )

    @mcp.tool()
    async def export_threat_model(name: str = "Threat Model") -> str:
        """Export the complete threat model as JSON.

        Generates a JSON export compatible with AWS Threat Composer format.
        Includes all threats, mitigations, links, and assumptions.

        Args:
            name: Name for the threat model export

        Returns:
            JSON string of the complete threat model
        """
        from threat_modeling_mcp_server.tools.assumption_manager import assumptions as all_assumptions

        model = ThreatModel(
            name=name,
            description=f"Threat model with {len(threats)} threats and {len(mitigations)} mitigations",
            threats=list(threats.values()),
            mitigations=list(mitigations.values()),
            mitigation_links=mitigation_links,
            assumptions=[a.model_dump() for a in all_assumptions.values()],
            metadata={
                "total_threats": len(threats),
                "total_mitigations": len(mitigations),
                "total_links": len(mitigation_links),
                "mitigated_threats": sum(1 for t in threats.values() if t.mitigated),
                "unmitigated_threats": sum(1 for t in threats.values() if not t.mitigated),
            },
        )

        logger.info(f"Exported threat model: {name}")
        return json.dumps(model.model_dump(), indent=2, default=str)
