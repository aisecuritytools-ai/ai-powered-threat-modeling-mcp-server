"""Trust Boundary Analyzer — manages trust zones and crossing points.

Trust boundaries separate areas of different trust levels. Crossing points
are where data or control flows cross these boundaries — these are prime
locations for security controls and threat identification.
"""

from typing import Dict, Optional, List
from pydantic import BaseModel, Field
from loguru import logger


class TrustZone(BaseModel):
    """A trust zone in the architecture."""
    id: str
    name: str
    trust_level: str = "medium"  # untrusted, low, medium, high, critical
    description: str = ""
    components: List[str] = Field(default_factory=list)


class CrossingPoint(BaseModel):
    """A point where data crosses a trust boundary."""
    id: str
    source_zone: str
    target_zone: str
    component_id: Optional[str] = None
    connection_id: Optional[str] = None
    controls: List[str] = Field(default_factory=list)
    description: str = ""


# Global state
trust_zones: Dict[str, TrustZone] = {}
crossing_points: Dict[str, CrossingPoint] = {}


def register_tools(mcp):
    """Register trust boundary analyzer tools with the MCP server."""

    @mcp.tool()
    async def add_trust_zone(
        id: str,
        name: str,
        trust_level: str = "medium",
        description: str = "",
        components: Optional[List[str]] = None,
    ) -> str:
        """Add a trust zone to the architecture.

        Trust zones group components by their trust level. Common zones:
        internet (untrusted), DMZ (low), internal network (medium),
        restricted/database tier (high), HSM/secrets (critical).

        Args:
            id: Unique identifier (e.g., "tz-001", "dmz")
            name: Zone name (e.g., "Internet", "DMZ", "Internal Network")
            trust_level: Trust level — untrusted, low, medium, high, critical
            description: What this zone represents
            components: List of component IDs in this zone

        Returns:
            Confirmation with zone details
        """
        if id in trust_zones:
            return f"❌ Trust zone '{id}' already exists."

        zone = TrustZone(
            id=id,
            name=name,
            trust_level=trust_level,
            description=description,
            components=components or [],
        )
        trust_zones[id] = zone
        logger.info(f"Added trust zone: {id} ({name})")

        return (
            f"✅ Trust zone added:\n"
            f"- **ID:** {id}\n"
            f"- **Name:** {name}\n"
            f"- **Trust level:** {trust_level}\n"
            f"- **Components:** {', '.join(components) if components else 'None yet'}\n"
            f"\nTotal trust zones: {len(trust_zones)}"
        )

    @mcp.tool()
    async def list_trust_zones() -> str:
        """List all trust zones.

        Returns:
            Markdown table of all trust zones
        """
        if not trust_zones:
            return "No trust zones defined. Use `add_trust_zone` to create zones."

        result = "# Trust Zones\n\n"
        result += "| ID | Name | Trust Level | Components |\n"
        result += "|----|------|-------------|------------|\n"

        for zone in trust_zones.values():
            comps = ", ".join(zone.components) if zone.components else "-"
            result += f"| {zone.id} | {zone.name} | {zone.trust_level} | {comps} |\n"

        result += f"\n**Total:** {len(trust_zones)} trust zones"
        return result

    @mcp.tool()
    async def delete_trust_zone(id: str) -> str:
        """Delete a trust zone.

        Args:
            id: Trust zone ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in trust_zones:
            return f"❌ Trust zone '{id}' not found. Available: {list(trust_zones.keys())}"

        del trust_zones[id]
        logger.info(f"Deleted trust zone: {id}")
        return f"✅ Trust zone '{id}' deleted. Remaining: {len(trust_zones)}"

    @mcp.tool()
    async def add_crossing_point(
        id: str,
        source_zone: str,
        target_zone: str,
        component_id: Optional[str] = None,
        connection_id: Optional[str] = None,
        controls: Optional[List[str]] = None,
        description: str = "",
    ) -> str:
        """Add a trust boundary crossing point.

        Crossing points are where data flows between trust zones. These are
        critical security boundaries that need controls.

        Args:
            id: Unique identifier (e.g., "cp-001")
            source_zone: Source trust zone ID
            target_zone: Target trust zone ID
            component_id: Component at the boundary (optional)
            connection_id: Connection crossing the boundary (optional)
            controls: Security controls at this crossing (optional)
            description: What crosses here and why

        Returns:
            Confirmation with crossing point details
        """
        if id in crossing_points:
            return f"❌ Crossing point '{id}' already exists."

        point = CrossingPoint(
            id=id,
            source_zone=source_zone,
            target_zone=target_zone,
            component_id=component_id,
            connection_id=connection_id,
            controls=controls or [],
            description=description,
        )
        crossing_points[id] = point
        logger.info(f"Added crossing point: {id}")

        return (
            f"✅ Crossing point added:\n"
            f"- **ID:** {id}\n"
            f"- **Boundary:** {source_zone} → {target_zone}\n"
            f"- **Component:** {component_id or 'N/A'}\n"
            f"- **Connection:** {connection_id or 'N/A'}\n"
            f"- **Controls:** {', '.join(controls) if controls else 'None ⚠️'}\n"
            f"\nTotal crossing points: {len(crossing_points)}"
        )

    @mcp.tool()
    async def list_crossing_points() -> str:
        """List all trust boundary crossing points.

        Returns:
            Markdown table of all crossing points
        """
        if not crossing_points:
            return "No crossing points defined. Use `add_crossing_point` to identify boundary crossings."

        result = "# Trust Boundary Crossing Points\n\n"
        result += "| ID | Source → Target | Component | Controls |\n"
        result += "|----|----------------|-----------|----------|\n"

        for cp in crossing_points.values():
            controls = ", ".join(cp.controls) if cp.controls else "⚠️ None"
            result += f"| {cp.id} | {cp.source_zone} → {cp.target_zone} | {cp.component_id or '-'} | {controls} |\n"

        result += f"\n**Total:** {len(crossing_points)} crossing points"
        uncontrolled = sum(1 for cp in crossing_points.values() if not cp.controls)
        if uncontrolled:
            result += f" (⚠️ {uncontrolled} without controls)"

        return result

    @mcp.tool()
    async def delete_crossing_point(id: str) -> str:
        """Delete a crossing point.

        Args:
            id: Crossing point ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in crossing_points:
            return f"❌ Crossing point '{id}' not found. Available: {list(crossing_points.keys())}"

        del crossing_points[id]
        logger.info(f"Deleted crossing point: {id}")
        return f"✅ Crossing point '{id}' deleted. Remaining: {len(crossing_points)}"

    @mcp.tool()
    async def clear_trust_boundaries() -> str:
        """Clear all trust zones and crossing points.

        Returns:
            Confirmation that all trust boundary data was cleared
        """
        global trust_zones, crossing_points
        count = len(trust_zones) + len(crossing_points)
        trust_zones = {}
        crossing_points = {}
        logger.info("Trust boundaries cleared")
        return f"✅ Trust boundaries cleared. Removed {count} items."
