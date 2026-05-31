"""Threat Model Plan Tool — returns a comprehensive 9-phase threat modeling plan.

This tool provides the AI assistant with a structured methodology for
conducting a complete STRIDE-based threat model.
"""

from loguru import logger


def register_tools(mcp):
    """Register threat model plan tools with the MCP server."""

    @mcp.tool()
    async def get_threat_modeling_plan() -> str:
        """Get a comprehensive 9-phase threat modeling plan.

        Returns a structured methodology for conducting STRIDE-based threat
        modeling. Use this at the start of any threat modeling session to
        understand the full workflow and available tools.

        Returns:
            Markdown-formatted 9-phase threat modeling plan
        """
        logger.info("Returning threat modeling plan")

        return """# 🛡️ AI-Powered Threat Modeling Plan

## Overview

This plan guides you through a structured 9-phase STRIDE threat modeling
process. Each phase builds on the previous one to produce a comprehensive
threat model.

---

## Phase 1: Business Context & Scope

**Objective:** Establish what we're protecting and why.

**Tools:**
- `set_business_context` — Define industry, data sensitivity, deployment model
- `get_organization_guidelines` — Load organization security policies
- `add_assumption` — Document assumptions about the system

**Activities:**
1. Define the system description and purpose
2. Identify the industry sector and regulatory requirements
3. Classify data sensitivity levels
4. Document deployment model (cloud, on-prem, hybrid)
5. List critical assets and geographic scope
6. Load organization-specific security guidelines

**Output:** Completed business context with assumptions documented.

---

## Phase 2: Architecture Analysis

**Objective:** Map the system's technical architecture.

**Tools:**
- `add_component` — Register system components
- `add_connection` — Define connections between components
- `add_data_store` — Register data stores

**Activities:**
1. Identify all system components (web apps, APIs, databases, etc.)
2. Map connections between components (protocols, encryption)
3. Document data stores and their classifications
4. Note authentication requirements for each component
5. Identify externally exposed surfaces

**Output:** Complete architecture map with components, connections, and data stores.

---

## Phase 3: Threat Actor Analysis

**Objective:** Identify who might attack the system and their capabilities.

**Tools:**
- `add_threat_actor` — Define threat actor profiles
- `analyze_threat_actors` — Get analysis of threat landscape

**Activities:**
1. Identify relevant threat actor categories
2. Define motivation, capability, and intent for each
3. Map actors to likely attack vectors
4. Consider insider threats
5. Assess nation-state and organized crime relevance

**Output:** Threat actor profiles with motivations and capabilities.

---

## Phase 4: Trust Boundary Analysis

**Objective:** Define trust zones and identify boundary crossings.

**Tools:**
- `add_trust_zone` — Define trust zones
- `add_crossing_point` — Identify boundary crossing points

**Activities:**
1. Define trust zones (internet, DMZ, internal, restricted)
2. Map components to their trust zones
3. Identify all boundary crossing points
4. Document authentication/authorization at boundaries
5. Assess data transformation at boundaries

**Output:** Trust boundary map with crossing points documented.

---

## Phase 5: Asset & Data Flow Analysis

**Objective:** Track sensitive data through the system.

**Tools:**
- `add_asset` — Register sensitive assets
- `add_flow` — Define data flows between components

**Activities:**
1. Identify all sensitive data assets
2. Classify assets by sensitivity level
3. Map data flows between components
4. Identify where data crosses trust boundaries
5. Document data transformations and storage points

**Output:** Asset inventory with complete data flow mapping.

---

## Phase 6: Threat Identification (STRIDE)

**Objective:** Systematically identify threats using STRIDE methodology.

**Tools:**
- `add_threat` — Register identified threats
- `get_organization_guidelines` — Reference org security requirements

**Activities:**
1. For each component/connection, apply STRIDE categories:
   - **S**poofing — Can identity be faked?
   - **T**ampering — Can data be modified?
   - **R**epudiation — Can actions be denied?
   - **I**nformation Disclosure — Can data leak?
   - **D**enial of Service — Can availability be impacted?
   - **E**levation of Privilege — Can access be escalated?
2. Focus on trust boundary crossings
3. Consider threat actor capabilities
4. Reference organization guidelines for mandatory controls
5. Assign risk levels (Critical/High/Medium/Low)

**Output:** Comprehensive threat list with STRIDE categorization and risk levels.

---

## Phase 7: Mitigation Planning

**Objective:** Define controls to address identified threats.

**Tools:**
- `add_mitigation` — Define mitigation controls
- `link_mitigation_to_threat` — Link mitigations to threats

**Activities:**
1. For each threat, identify appropriate mitigations
2. Prioritize mitigations by risk level and feasibility
3. Link mitigations to the threats they address
4. Define implementation details and ownership
5. Ensure organization mandatory controls are included
6. Validate against organization guidelines

**Output:** Mitigation plan with priorities and assignments.

---

## Phase 8: Residual Risk Analysis

**Objective:** Assess remaining risk after mitigations.

**Tools:**
- `validate_against_guidelines` — Check compliance coverage
- `get_threat_model_progress` — Review overall progress

**Activities:**
1. Review threats with no mitigations
2. Assess effectiveness of proposed mitigations
3. Identify accepted risks and document rationale
4. Validate compliance with organization guidelines
5. Calculate overall risk posture

**Output:** Residual risk assessment with accepted risk documentation.

---

## Phase 9: Output & Export

**Objective:** Generate the final threat model deliverable.

**Tools:**
- `export_threat_model` — Export complete threat model (JSON)
- `get_threat_model_progress` — Final progress summary

**Activities:**
1. Review completeness of all phases
2. Export threat model in standard format
3. Generate executive summary
4. Document next steps and review cadence
5. Archive for future reference

**Output:** Complete threat model export (compatible with AWS Threat Composer).

---

## Tips for Effective Threat Modeling

- **Start broad, then focus** — Don't get lost in details early
- **Use assumptions** — Document what you don't know
- **Reference guidelines** — Organization policies drive requirements
- **Iterate** — Threat models are living documents
- **Prioritize** — Focus mitigations on highest-risk threats first
- **Collaborate** — Involve developers, architects, and security teams
"""
