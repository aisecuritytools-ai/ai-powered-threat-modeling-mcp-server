"""Step Orchestrator — 9-phase workflow guidance for threat modeling.

Provides phase-by-phase guidance, tracks progress, and helps the AI
assistant navigate the structured threat modeling workflow.
"""

from loguru import logger

# Global state
current_phase: int = 1

PHASES = {
    1: "Business Context & Scope",
    2: "Architecture Analysis",
    3: "Threat Actor Analysis",
    4: "Trust Boundary Analysis",
    5: "Asset & Data Flow Analysis",
    6: "Threat Identification (STRIDE)",
    7: "Mitigation Planning",
    8: "Residual Risk Analysis",
    9: "Output & Export",
}


def register_tools(mcp):
    """Register step orchestrator tools with the MCP server."""

    @mcp.tool()
    async def get_phase_1_guidance() -> str:
        """Get guidance for Phase 1: Business Context & Scope.

        Returns:
            Detailed instructions for completing Phase 1
        """
        return """# Phase 1: Business Context & Scope

## Objective
Establish what system we're protecting, its business value, and constraints.

## Steps

1. **Define the system** — Use `set_business_context` with:
   - System description (what it does, who uses it)
   - Industry sector
   - Data sensitivity level
   - Deployment model

2. **Set compliance requirements** — Include all applicable frameworks:
   - GDPR, PCI-DSS, HIPAA, SOC2, ISO27001, NIST, etc.

3. **Identify critical assets** — What are we protecting?
   - User data, financial records, intellectual property
   - System availability, reputation

4. **Load organization guidelines** — Call `get_organization_guidelines()`
   - Review mandatory security controls
   - Note industry-specific requirements

5. **Document assumptions** — Use `add_assumption` for:
   - Things believed true but not verified
   - Scope boundaries and exclusions
   - Environmental assumptions

## Tools to Use
- `set_business_context`
- `get_organization_guidelines`
- `add_assumption`
- `validate_business_context_completeness`

## Completion Criteria
- Business context fully populated
- Compliance frameworks identified
- Critical assets listed
- Key assumptions documented
- Organization guidelines reviewed
"""

    @mcp.tool()
    async def get_phase_2_guidance() -> str:
        """Get guidance for Phase 2: Architecture Analysis.

        Returns:
            Detailed instructions for completing Phase 2
        """
        return """# Phase 2: Architecture Analysis

## Objective
Map the complete technical architecture of the system.

## Steps

1. **Identify components** — Use `add_component` for each:
   - Web applications, APIs, microservices
   - Databases, caches, message queues
   - Load balancers, CDNs, gateways
   - External services and integrations

2. **Map connections** — Use `add_connection` for:
   - All communication paths between components
   - Protocols used (HTTPS, gRPC, TCP, etc.)
   - Authentication methods on each connection
   - Whether connections are encrypted

3. **Register data stores** — Use `add_data_store` for:
   - All databases and persistent storage
   - Caches and temporary storage
   - File systems and object storage
   - Data classification for each store

4. **Note external exposure** — Mark components that are:
   - Internet-facing (exposed_externally=True)
   - Accessible without authentication

## Tools to Use
- `add_component`, `list_components`
- `add_connection`, `list_connections`
- `add_data_store`, `list_data_stores`

## Completion Criteria
- All system components registered
- All connections mapped with security properties
- Data stores documented with classifications
- External attack surface identified
"""

    @mcp.tool()
    async def get_phase_3_guidance() -> str:
        """Get guidance for Phase 3: Threat Actor Analysis.

        Returns:
            Detailed instructions for completing Phase 3
        """
        return """# Phase 3: Threat Actor Analysis

## Objective
Identify who might attack the system and understand their capabilities.

## Steps

1. **Define threat actors** — Use `add_threat_actor` for each:
   - External attackers (opportunistic, targeted)
   - Insider threats (malicious, negligent)
   - Nation-state actors (if applicable)
   - Organized crime groups
   - Hacktivists
   - Script kiddies / automated attacks

2. **Assess capabilities** — For each actor:
   - Skill level (low, medium, high, advanced)
   - Resources available
   - Persistence and patience

3. **Define motivations** — What drives each actor:
   - Financial gain, espionage, disruption
   - Revenge, ideology, curiosity

4. **Map attack vectors** — Likely methods:
   - Phishing, credential stuffing, exploitation
   - Supply chain, social engineering
   - Physical access, insider access

## Tools to Use
- `add_threat_actor`
- `analyze_threat_actors`
- `list_threat_actors`

## Completion Criteria
- Relevant threat actors identified
- Capabilities and motivations documented
- Attack vectors mapped
- Threat landscape analyzed
"""

    @mcp.tool()
    async def get_phase_4_guidance() -> str:
        """Get guidance for Phase 4: Trust Boundary Analysis.

        Returns:
            Detailed instructions for completing Phase 4
        """
        return """# Phase 4: Trust Boundary Analysis

## Objective
Define trust zones and identify where data crosses security boundaries.

## Steps

1. **Define trust zones** — Use `add_trust_zone` for:
   - Internet / Public (untrusted)
   - DMZ / Edge (low trust)
   - Internal Network (medium trust)
   - Database Tier (high trust)
   - Secrets / HSM (critical trust)

2. **Assign components to zones** — Each component belongs to a zone

3. **Identify crossing points** — Use `add_crossing_point` for:
   - Every place data crosses between zones
   - Note which component/connection is at the boundary
   - Document existing controls at each crossing

4. **Assess boundary controls** — For each crossing:
   - Authentication requirements
   - Authorization checks
   - Input validation
   - Encryption requirements

## Tools to Use
- `add_trust_zone`, `list_trust_zones`
- `add_crossing_point`, `list_crossing_points`

## Completion Criteria
- All trust zones defined
- Components assigned to zones
- Crossing points identified
- Controls at boundaries documented
"""

    @mcp.tool()
    async def get_phase_5_guidance() -> str:
        """Get guidance for Phase 5: Asset & Data Flow Analysis.

        Returns:
            Detailed instructions for completing Phase 5
        """
        return """# Phase 5: Asset & Data Flow Analysis

## Objective
Track sensitive data through the system and identify exposure points.

## Steps

1. **Register assets** — Use `add_asset` for:
   - User PII (names, emails, addresses)
   - Authentication credentials
   - Payment/financial data
   - API keys and tokens
   - Business-sensitive data
   - Health records (if applicable)

2. **Map data flows** — Use `add_flow` for:
   - How each asset moves through the system
   - Which components process each asset
   - Where assets cross trust boundaries
   - Encryption status at each point

3. **Identify exposure points** — Where assets are:
   - Stored (at rest)
   - Transmitted (in transit)
   - Processed (in use)
   - Logged or cached

## Tools to Use
- `add_asset`, `list_assets`
- `add_flow`, `list_flows`

## Completion Criteria
- All sensitive assets registered
- Data flows mapped end-to-end
- Boundary crossings identified
- Encryption gaps noted
"""

    @mcp.tool()
    async def get_phase_6_guidance() -> str:
        """Get guidance for Phase 6: Threat Identification (STRIDE).

        Returns:
            Detailed instructions for completing Phase 6
        """
        return """# Phase 6: Threat Identification (STRIDE)

## Objective
Systematically identify threats using STRIDE methodology.

## STRIDE Categories

| Category | Question | Example |
|----------|----------|---------|
| **S**poofing | Can identity be faked? | Stolen credentials, session hijacking |
| **T**ampering | Can data be modified? | SQL injection, man-in-the-middle |
| **R**epudiation | Can actions be denied? | Missing audit logs, unsigned transactions |
| **I**nformation Disclosure | Can data leak? | Verbose errors, unencrypted storage |
| **D**enial of Service | Can availability be impacted? | DDoS, resource exhaustion |
| **E**levation of Privilege | Can access be escalated? | IDOR, privilege escalation |

## Steps

1. **For each component** — Apply all 6 STRIDE categories
2. **For each connection** — Focus on tampering and information disclosure
3. **For each trust boundary crossing** — All categories apply
4. **Reference guidelines** — Call `get_organization_guidelines` for mandatory controls
5. **Assign risk levels** — Based on likelihood × impact

## Tools to Use
- `add_threat`
- `get_organization_guidelines`
- `list_threats`

## Completion Criteria
- All components analyzed with STRIDE
- Trust boundary crossings have threats identified
- Risk levels assigned to all threats
- Organization mandatory controls covered
"""

    @mcp.tool()
    async def get_phase_7_guidance() -> str:
        """Get guidance for Phase 7: Mitigation Planning.

        Returns:
            Detailed instructions for completing Phase 7
        """
        return """# Phase 7: Mitigation Planning

## Objective
Define security controls to address identified threats.

## Steps

1. **For each threat** — Define mitigations:
   - What control addresses this threat?
   - How should it be implemented?
   - Who is responsible?

2. **Prioritize** — Based on:
   - Threat risk level (address critical/high first)
   - Implementation feasibility
   - Cost vs. risk reduction

3. **Link mitigations to threats** — Use `link_mitigation_to_threat`
   - One mitigation can address multiple threats
   - One threat may need multiple mitigations

4. **Set status** — Track implementation:
   - proposed → in_progress → implemented → verified

## Tools to Use
- `add_mitigation`
- `link_mitigation_to_threat`
- `list_mitigations`

## Completion Criteria
- All high/critical threats have mitigations
- Mitigations linked to threats
- Priorities and ownership assigned
- Implementation details documented
"""

    @mcp.tool()
    async def get_phase_8_guidance() -> str:
        """Get guidance for Phase 8: Residual Risk Analysis.

        Returns:
            Detailed instructions for completing Phase 8
        """
        return """# Phase 8: Residual Risk Analysis

## Objective
Assess remaining risk after mitigations are applied.

## Steps

1. **Review unmitigated threats** — Are any acceptable?
   - Document risk acceptance rationale
   - Get stakeholder sign-off

2. **Assess mitigation effectiveness** — For each mitigation:
   - Does it fully address the threat?
   - Are there bypass scenarios?
   - What's the residual risk?

3. **Validate compliance** — Use `validate_against_guidelines`:
   - Are all mandatory controls covered?
   - Any compliance gaps?

4. **Calculate risk posture** — Overall assessment:
   - Total threats vs. mitigated threats
   - Critical/high risks remaining
   - Compliance score

## Tools to Use
- `validate_against_guidelines`
- `get_threat_model_progress`
- `list_threats` (check mitigated status)

## Completion Criteria
- All threats reviewed for residual risk
- Risk acceptance documented
- Compliance validated
- Overall risk posture assessed
"""

    @mcp.tool()
    async def get_phase_9_guidance() -> str:
        """Get guidance for Phase 9: Output & Export.

        Returns:
            Detailed instructions for completing Phase 9
        """
        return """# Phase 9: Output & Export

## Objective
Generate the final threat model deliverable.

## Steps

1. **Review completeness** — Use `get_threat_model_progress`:
   - All phases completed?
   - Any gaps to address?

2. **Export threat model** — Use `export_threat_model`:
   - Generates JSON compatible with AWS Threat Composer
   - Includes all threats, mitigations, links, assumptions

3. **Generate summary** — Key findings:
   - Total threats identified
   - Critical/high risk items
   - Mitigation coverage
   - Compliance score

4. **Document next steps**:
   - Review cadence (quarterly recommended)
   - Trigger events for re-assessment
   - Ownership and maintenance

## Tools to Use
- `get_threat_model_progress`
- `export_threat_model`

## Completion Criteria
- Threat model exported
- Summary generated
- Next steps documented
- Stakeholders informed
"""

    @mcp.tool()
    async def get_current_phase_status() -> str:
        """Get the current phase and overall workflow status.

        Returns:
            Current phase number, name, and progress summary
        """
        global current_phase

        result = f"# Workflow Status\n\n"
        result += f"**Current Phase:** {current_phase} — {PHASES.get(current_phase, 'Unknown')}\n\n"
        result += "## Phase Progress\n\n"

        for phase_num, phase_name in PHASES.items():
            if phase_num < current_phase:
                status = "✅ Complete"
            elif phase_num == current_phase:
                status = "🔄 In Progress"
            else:
                status = "⬜ Pending"
            result += f"| Phase {phase_num} | {phase_name} | {status} |\n"

        return result

    @mcp.tool()
    async def advance_phase() -> str:
        """Advance to the next phase of the workflow.

        Call this when the current phase is complete and you're ready
        to move to the next step.

        Returns:
            Confirmation of phase advancement
        """
        global current_phase

        if current_phase >= 9:
            return "✅ All phases complete! Use `export_threat_model` to generate the final output."

        old_phase = current_phase
        current_phase += 1
        logger.info(f"Advanced from phase {old_phase} to {current_phase}")

        return (
            f"✅ Advanced to Phase {current_phase}: {PHASES[current_phase]}\n\n"
            f"Use `get_phase_{current_phase}_guidance()` for detailed instructions."
        )

    @mcp.tool()
    async def get_threat_model_progress() -> str:
        """Get a comprehensive progress report of the threat model.

        Checks all data stores to assess completeness across all phases.

        Returns:
            Detailed progress report with statistics
        """
        from threat_modeling_mcp_server.tools.business_context import business_context
        from threat_modeling_mcp_server.tools.assumption_manager import assumptions
        from threat_modeling_mcp_server.tools.architecture_analyzer import components, connections, data_stores
        from threat_modeling_mcp_server.tools.threat_actor_analyzer import threat_actors
        from threat_modeling_mcp_server.tools.trust_boundary_analyzer import trust_zones, crossing_points
        from threat_modeling_mcp_server.tools.asset_flow_analyzer import assets, flows
        from threat_modeling_mcp_server.tools.threat_generator import threats, mitigations, mitigation_links

        result = "# Threat Model Progress Report\n\n"
        result += f"**Current Phase:** {current_phase}/9 — {PHASES.get(current_phase, 'Unknown')}\n\n"

        result += "## Data Summary\n\n"
        result += "| Category | Count | Status |\n"
        result += "|----------|-------|--------|\n"

        has_context = bool(business_context.description)
        result += f"| Business Context | {'Set' if has_context else 'Not set'} | {'✅' if has_context else '❌'} |\n"
        result += f"| Assumptions | {len(assumptions)} | {'✅' if assumptions else '⬜'} |\n"
        result += f"| Components | {len(components)} | {'✅' if components else '❌'} |\n"
        result += f"| Connections | {len(connections)} | {'✅' if connections else '⬜'} |\n"
        result += f"| Data Stores | {len(data_stores)} | {'✅' if data_stores else '⬜'} |\n"
        result += f"| Threat Actors | {len(threat_actors)} | {'✅' if threat_actors else '⬜'} |\n"
        result += f"| Trust Zones | {len(trust_zones)} | {'✅' if trust_zones else '⬜'} |\n"
        result += f"| Crossing Points | {len(crossing_points)} | {'✅' if crossing_points else '⬜'} |\n"
        result += f"| Assets | {len(assets)} | {'✅' if assets else '⬜'} |\n"
        result += f"| Data Flows | {len(flows)} | {'✅' if flows else '⬜'} |\n"
        result += f"| Threats | {len(threats)} | {'✅' if threats else '❌'} |\n"
        result += f"| Mitigations | {len(mitigations)} | {'✅' if mitigations else '⬜'} |\n"
        result += f"| Mitigation Links | {len(mitigation_links)} | {'✅' if mitigation_links else '⬜'} |\n"

        # Risk summary
        if threats:
            result += "\n## Risk Summary\n\n"
            risk_counts = {}
            for t in threats.values():
                level = t.risk_level.value
                risk_counts[level] = risk_counts.get(level, 0) + 1

            for level in ["critical", "high", "medium", "low", "minimal"]:
                if level in risk_counts:
                    result += f"- **{level.capitalize()}:** {risk_counts[level]} threats\n"

            mitigated = sum(1 for t in threats.values() if t.mitigated)
            result += f"\n**Mitigated:** {mitigated}/{len(threats)} ({(mitigated/len(threats)*100):.0f}%)\n"

        return result
