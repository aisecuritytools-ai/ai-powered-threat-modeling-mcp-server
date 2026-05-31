"""Threat Modeling MCP Server implementation.

This module provides the core MCP server for AI-powered threat modeling.
It registers all threat modeling tools and runs the server via stdio or SSE transport.
"""

import sys
import os
from loguru import logger
from mcp.server.fastmcp import FastMCP

# Import tool modules
import threat_modeling_mcp_server.tools.threat_model_plan as threat_model_plan
import threat_modeling_mcp_server.tools.assumption_manager as assumption_manager
import threat_modeling_mcp_server.tools.business_context as business_context
import threat_modeling_mcp_server.tools.architecture_analyzer as architecture_analyzer
import threat_modeling_mcp_server.tools.threat_actor_analyzer as threat_actor_analyzer
import threat_modeling_mcp_server.tools.trust_boundary_analyzer as trust_boundary_analyzer
import threat_modeling_mcp_server.tools.asset_flow_analyzer as asset_flow_analyzer
import threat_modeling_mcp_server.tools.threat_generator as threat_generator
import threat_modeling_mcp_server.tools.step_orchestrator as step_orchestrator
import threat_modeling_mcp_server.tools.organization_guidelines as organization_guidelines
import threat_modeling_mcp_server.tools.data_model_types as data_model_types

# List of all tool modules
TOOL_MODULES = [
    threat_model_plan,
    assumption_manager,
    business_context,
    architecture_analyzer,
    threat_actor_analyzer,
    trust_boundary_analyzer,
    asset_flow_analyzer,
    threat_generator,
    data_model_types,
    step_orchestrator,
    organization_guidelines,
]

# Set up logging
logger.remove()
logger.add(sys.stderr, level=os.getenv('FASTMCP_LOG_LEVEL', 'WARNING'))

# Server instructions
from threat_modeling_mcp_server.tools.organization_guidelines import GUIDELINES_FOR_INSTRUCTIONS

SERVER_INSTRUCTIONS = """
# Threat Modeling MCP Server

This server provides tools for structured STRIDE threat modeling with
customizable organization security guidelines.

## Workflow (9 Phases)

1. **Business Context** — Set industry, data sensitivity, scope
2. **Architecture Analysis** — Components, connections, data stores
3. **Threat Actor Analysis** — Profiles, motivations, capabilities
4. **Trust Boundary Analysis** — Zones, crossing points
5. **Asset Flow Analysis** — Data flows, sensitivity classification
6. **Threat Identification** — STRIDE-based threat discovery
7. **Mitigation Planning** — Controls, priorities, assignments
8. **Residual Risk Analysis** — Remaining risk after mitigations
9. **Output Generation** — Export to JSON/Markdown

## Organization Guidelines

Call `get_organization_guidelines()` during Phase 1 and Phase 6 to load
your organization's security policies. Guidelines are loaded from .md files
in the `guidelines/` directory — teams can customize these without code changes.

## Available Tools

### Threat Modeling Plan
- `get_threat_modeling_plan`: Get a comprehensive threat modeling plan

### Assumption Management
- `add_assumption`, `list_assumptions`, `get_assumption`, `update_assumption`, `delete_assumption`

### Business Context
- `set_business_context`, `get_business_context`, `clear_business_context`
- `validate_business_context_completeness`, `get_business_context_features`

### Architecture Analysis
- `add_component`, `update_component`, `list_components`, `delete_component`
- `add_connection`, `update_connection`, `list_connections`, `delete_connection`
- `add_data_store`, `update_data_store`, `list_data_stores`, `delete_data_store`

### Threat Actor Analysis
- `add_threat_actor`, `update_threat_actor`, `list_threat_actors`, `delete_threat_actor`
- `analyze_threat_actors`, `reset_threat_actors`

### Trust Boundary Analysis
- `add_trust_zone`, `update_trust_zone`, `list_trust_zones`, `delete_trust_zone`
- `add_crossing_point`, `update_crossing_point`, `list_crossing_points`, `delete_crossing_point`

### Asset Flow Analysis
- `add_asset`, `update_asset`, `list_assets`, `delete_asset`
- `add_flow`, `update_flow`, `list_flows`, `delete_flow`

### Threat Generator
- `add_threat`, `update_threat`, `list_threats`, `get_threat`, `delete_threat`
- `add_mitigation`, `update_mitigation`, `list_mitigations`, `delete_mitigation`
- `link_mitigation_to_threat`, `export_threat_model`

### Data Model Types
- `get_data_model_types`, `list_data_models`

### Step Orchestrator
- `get_phase_1_guidance` through `get_phase_9_guidance`
- `get_current_phase_status`, `advance_phase`, `get_threat_model_progress`

### Organization Guidelines
- `get_organization_guidelines`: Load organization security policies
- `list_guideline_sections`: List available guideline sections
- `validate_against_guidelines`: Validate threat model against org policies
""" + GUIDELINES_FOR_INSTRUCTIONS

# Server dependencies
SERVER_DEPENDENCIES = ['pydantic']


# Create MCP server instance
mcp: FastMCP = FastMCP(
    'threat-modeling-mcp-server',
    instructions=SERVER_INSTRUCTIONS,
    dependencies=SERVER_DEPENDENCIES,
    host=os.getenv('MCP_HOST', '0.0.0.0'),
    port=int(os.getenv('MCP_PORT', '8080')),
)

# Register all tools from modules
for module in TOOL_MODULES:
    module.register_tools(mcp)


def main():
    """Run the threat modeling MCP server."""
    import argparse

    parser = argparse.ArgumentParser(description='AI Threat Modeling MCP Server')
    parser.add_argument(
        '--transport',
        choices=['stdio', 'sse'],
        default=os.getenv('MCP_TRANSPORT', 'stdio'),
        help='Transport type: stdio (local/IDE) or sse (HTTP deployment)',
    )
    args = parser.parse_args()

    logger.info(f'Starting Threat Modeling MCP Server (transport={args.transport})')
    mcp.run(transport=args.transport)


if __name__ == '__main__':
    main()
