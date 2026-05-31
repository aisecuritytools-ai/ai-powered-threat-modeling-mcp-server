"""State Collector — collects all global state from tool modules for export.

Provides a single function to gather the complete state of the threat model
from all tool modules. Used by the export functionality.
"""

from typing import Dict, Any


def collect_all_state() -> Dict[str, Any]:
    """Collect all global state from tool modules.

    Returns:
        Dictionary containing all threat model state
    """
    from threat_modeling_mcp_server.tools.business_context import business_context
    from threat_modeling_mcp_server.tools.assumption_manager import assumptions
    from threat_modeling_mcp_server.tools.architecture_analyzer import (
        components, connections, data_stores,
    )
    from threat_modeling_mcp_server.tools.threat_actor_analyzer import threat_actors
    from threat_modeling_mcp_server.tools.trust_boundary_analyzer import (
        trust_zones, crossing_points,
    )
    from threat_modeling_mcp_server.tools.asset_flow_analyzer import assets, flows
    from threat_modeling_mcp_server.tools.threat_generator import (
        threats, mitigations, mitigation_links,
    )
    from threat_modeling_mcp_server.tools.step_orchestrator import current_phase

    return {
        "business_context": business_context.model_dump(),
        "assumptions": {k: v.model_dump() for k, v in assumptions.items()},
        "architecture": {
            "components": {k: v.model_dump() for k, v in components.items()},
            "connections": {k: v.model_dump() for k, v in connections.items()},
            "data_stores": {k: v.model_dump() for k, v in data_stores.items()},
        },
        "threat_actors": {k: v.model_dump() for k, v in threat_actors.items()},
        "trust_boundaries": {
            "zones": {k: v.model_dump() for k, v in trust_zones.items()},
            "crossing_points": {k: v.model_dump() for k, v in crossing_points.items()},
        },
        "assets_and_flows": {
            "assets": {k: v.model_dump() for k, v in assets.items()},
            "flows": {k: v.model_dump() for k, v in flows.items()},
        },
        "threats": {k: v.model_dump() for k, v in threats.items()},
        "mitigations": {k: v.model_dump() for k, v in mitigations.items()},
        "mitigation_links": [link.model_dump() for link in mitigation_links],
        "workflow": {
            "current_phase": current_phase,
        },
        "statistics": {
            "total_assumptions": len(assumptions),
            "total_components": len(components),
            "total_connections": len(connections),
            "total_data_stores": len(data_stores),
            "total_threat_actors": len(threat_actors),
            "total_trust_zones": len(trust_zones),
            "total_crossing_points": len(crossing_points),
            "total_assets": len(assets),
            "total_flows": len(flows),
            "total_threats": len(threats),
            "total_mitigations": len(mitigations),
            "total_mitigation_links": len(mitigation_links),
        },
    }
