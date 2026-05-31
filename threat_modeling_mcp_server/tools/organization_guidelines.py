"""Organization Security Guidelines for the Threat Modeling MCP Server.

This module loads organization-specific security guidelines from .md files
in the `guidelines/` directory. Security teams can edit those .md files directly
without touching Python code.

## How to Add Your Organization's Guidelines

1. Edit or replace the .md files in `threat_modeling_mcp_server/guidelines/`
2. Each file is a numbered markdown document (e.g., `01-principles.md`)
3. Files are loaded alphabetically — numbering controls the order
4. Redeploy the server to pick up changes

## Guidelines Directory Structure

    threat_modeling_mcp_server/guidelines/
    ├── 01-principles.md          # Core security principles
    ├── 02-authnz.md              # Authentication & authorization
    ├── 03-data-protection.md     # Data protection & encryption
    ├── 04-network-security.md    # Network security controls
    ├── 05-logging-monitoring.md  # Logging & monitoring
    ├── 06-supply-chain.md        # Supply chain security
    ├── 07-regulatory.md          # Regulatory compliance
    ├── 08-threat-actors.md       # Known threat actors
    ├── 09-approved-tech-stack.md # Approved technologies
    └── 10-enforcement-rules.md   # Mandatory enforcement rules

To add new guidelines: just add a new .md file to the guidelines/ directory.
To update guidelines: edit the .md file and redeploy.
"""

import os
from pathlib import Path
from typing import Optional, Dict
from loguru import logger

# Guidelines directory — relative to this file's package
GUIDELINES_DIR = Path(__file__).parent.parent / "guidelines"

# Map friendly names to file patterns
SECTION_MAP = {
    "principles": "01-principles",
    "authnz": "02-authnz",
    "data": "03-data-protection",
    "network": "04-network-security",
    "logging": "05-logging-monitoring",
    "supply_chain": "06-supply-chain",
    "regulatory": "07-regulatory",
    "threat_actors": "08-threat-actors",
    "tech_stack": "09-approved-tech-stack",
    "rules": "10-enforcement-rules",
}


def _load_guideline_file(filename: str) -> str:
    """Load a single guideline .md file."""
    filepath = GUIDELINES_DIR / f"{filename}.md"
    if filepath.exists():
        return filepath.read_text(encoding="utf-8")
    logger.warning(f"Guideline file not found: {filepath}")
    return ""


def _load_all_guidelines() -> Dict[str, str]:
    """Load all guideline .md files from the guidelines directory."""
    guidelines = {}
    if not GUIDELINES_DIR.exists():
        logger.warning(f"Guidelines directory not found: {GUIDELINES_DIR}")
        return guidelines
    for md_file in sorted(GUIDELINES_DIR.glob("*.md")):
        guidelines[md_file.stem] = md_file.read_text(encoding="utf-8")
    return guidelines


def get_full_guidelines(section: Optional[str] = None) -> str:
    """Get organization security guidelines from .md files."""
    if section and section.lower() in SECTION_MAP:
        filename = SECTION_MAP[section.lower()]
        content = _load_guideline_file(filename)
        if content:
            return content
        return f"Section '{section}' not found."

    all_guidelines = _load_all_guidelines()
    if not all_guidelines:
        return "No guidelines found. Add .md files to the guidelines/ directory."

    result = "# Organization Security Guidelines\n\n"
    result += "These guidelines MUST be applied during all threat modeling activities.\n\n"
    result += "---\n\n"
    for section_name, content in all_guidelines.items():
        result += content + "\n\n---\n\n"
    return result


def get_available_sections() -> str:
    """Get list of available guideline sections."""
    all_guidelines = _load_all_guidelines()
    result = "# Available Guideline Sections\n\n"
    result += "Use the `section` parameter to retrieve a specific section:\n\n"
    for friendly_name, filename in SECTION_MAP.items():
        exists = (GUIDELINES_DIR / f"{filename}.md").exists()
        status = "✅" if exists else "❌"
        result += f"- `{friendly_name}` → {filename}.md {status}\n"
    if all_guidelines:
        mapped_files = set(SECTION_MAP.values())
        extra_files = [f for f in all_guidelines.keys() if f not in mapped_files]
        if extra_files:
            result += "\n**Additional guidelines:**\n"
            for f in extra_files:
                result += f"- {f}.md\n"
    return result


def _build_instructions_summary() -> str:
    """Build a summary of guidelines for SERVER_INSTRUCTIONS."""
    summary = """
    ## Organization Security Requirements

    When performing threat modeling, consider and enforce your organization's
    security requirements. Use `get_organization_guidelines()` to retrieve
    the full detailed guidelines.

    Default guidelines cover:
    - Authentication & authorization (OAuth2/OIDC, MFA)
    - Encryption (AES-256 at rest, TLS 1.2+ in transit)
    - Network security (WAF, segmentation)
    - Compliance (GDPR, PCI-DSS, SOC2)
    - Logging & monitoring (SIEM, audit trails)
    - Supply chain security (dependency scanning, SBOM)
    - Secrets management (no hardcoded credentials)

    Teams can customize these by editing .md files in the guidelines/ directory.
    """
    return summary


# Export for server.py
GUIDELINES_FOR_INSTRUCTIONS = _build_instructions_summary()


# ─── MCP Tool Registration ─────────────────────────────────────────────────────

def register_tools(mcp):
    """Register organization guidelines tools with the MCP server."""

    @mcp.tool()
    async def get_organization_guidelines(
        section: Optional[str] = None,
    ) -> str:
        """Get organization security guidelines for threat modeling.

        Returns your organization's mandatory security controls, principles,
        and compliance requirements that MUST be considered during threat modeling.

        Call this tool during Phase 1 (Business Context) and Phase 6 (Threat
        Identification) to ensure all organizational requirements are covered.

        Guidelines are loaded from .md files in the guidelines/ directory.
        Security teams can update these files without code changes.

        Args:
            section: Optional section to retrieve. Options: 'principles', 'authnz',
                     'data', 'network', 'logging', 'supply_chain', 'regulatory',
                     'threat_actors', 'tech_stack', 'rules'.
                     If not specified, returns ALL guidelines.

        Returns:
            Markdown-formatted organization security guidelines
        """
        logger.info(f"Retrieving organization guidelines (section: {section or 'all'})")
        return get_full_guidelines(section)

    @mcp.tool()
    async def list_guideline_sections() -> str:
        """List all available organization security guideline sections.

        Shows which guideline .md files are available and their section names
        for use with get_organization_guidelines.

        Returns:
            List of available guideline sections
        """
        logger.info("Listing available guideline sections")
        return get_available_sections()

    @mcp.tool()
    async def validate_against_guidelines() -> str:
        """Validate the current threat model against organization security guidelines.

        Checks if the current threats and mitigations adequately cover all
        mandatory security controls. Returns a compliance gap analysis.

        Returns:
            A compliance gap analysis showing which guidelines are covered
            and which are missing from the current threat model.
        """
        logger.info("Validating threat model against organization guidelines")

        try:
            from threat_modeling_mcp_server.tools.threat_generator import threats, mitigations

            result = "# Organization Guidelines Compliance Validation\n\n"
            result += f"**Threats in model:** {len(threats)}\n"
            result += f"**Mitigations in model:** {len(mitigations)}\n\n"

            mandatory_controls = [
                ("Authentication (OAuth2/OIDC)", ["authentication", "oauth", "oidc", "sso"]),
                ("Multi-Factor Authentication", ["mfa", "multi-factor", "2fa"]),
                ("Encryption at Rest", ["encryption at rest", "aes", "kms"]),
                ("Encryption in Transit (TLS)", ["tls", "https", "encryption in transit"]),
                ("Web Application Firewall", ["waf", "web application firewall"]),
                ("Input Validation", ["input validation", "sanitization", "parameterized"]),
                ("Authorization Checks", ["authorization", "rbac", "access control"]),
                ("Audit Logging", ["audit", "logging", "siem"]),
                ("Rate Limiting", ["rate limit", "throttl", "dos protection"]),
                ("Secrets Management", ["secrets", "vault", "credential management"]),
                ("Data Protection (GDPR/PII)", ["gdpr", "data protection", "privacy", "pii"]),
                ("Dependency Scanning", ["dependency", "vulnerability scan", "sca", "sbom"]),
            ]

            result += "## Mandatory Control Coverage\n\n"
            result += "| Control | Threat? | Mitigation? | Status |\n"
            result += "|---------|---------|-------------|--------|\n"

            covered_count = 0
            gaps = []

            for control_name, keywords in mandatory_controls:
                threat_covered = any(
                    any(kw in (t.threatAction + " " + t.threatImpact + " " + (t.statement or "")).lower()
                        for kw in keywords)
                    for t in threats.values()
                )
                mitigation_covered = any(
                    any(kw in (m.content + " " + (m.implementation_details or "")).lower()
                        for kw in keywords)
                    for m in mitigations.values()
                )

                if threat_covered and mitigation_covered:
                    status = "✅ Covered"
                    covered_count += 1
                elif threat_covered or mitigation_covered:
                    status = "⚠️ Partial"
                    covered_count += 0.5
                    gaps.append((control_name, threat_covered, mitigation_covered))
                else:
                    status = "❌ Missing"
                    gaps.append((control_name, threat_covered, mitigation_covered))

                result += f"| {control_name} | {'✅' if threat_covered else '❌'} | {'✅' if mitigation_covered else '❌'} | {status} |\n"

            total = len(mandatory_controls)
            score = (covered_count / total) * 100
            result += f"\n## Compliance Score: {score:.0f}%\n\n"

            if gaps:
                result += "### Gaps to Address\n\n"
                for control_name, has_threat, has_mitigation in gaps:
                    result += f"- **{control_name}**: "
                    if not has_threat:
                        result += "Add threat(s) covering this area. "
                    if not has_mitigation:
                        result += "Add mitigation(s) addressing this control."
                    result += "\n"
            else:
                result += "All mandatory controls are covered. ✅\n"

            return result

        except Exception as e:
            logger.error(f"Error validating against guidelines: {e}")
            return f"Error during validation: {str(e)}"
