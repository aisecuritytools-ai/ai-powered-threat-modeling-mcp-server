"""Asset Flow Analyzer — manages assets and data flows.

Assets are the valuable data and resources in the system. Data flows
track how assets move between components, crossing trust boundaries.
"""

from typing import Dict, Optional, List
from pydantic import BaseModel, Field
from loguru import logger


class Asset(BaseModel):
    """A sensitive asset in the system."""
    id: str
    name: str
    type: str = "data"  # data, credential, key, token, pii, phi, financial
    sensitivity: str = "internal"  # public, internal, confidential, restricted
    owner: Optional[str] = None
    description: str = ""


class DataFlow(BaseModel):
    """A data flow between components."""
    id: str
    name: str
    source_id: str
    target_id: str
    asset_ids: List[str] = Field(default_factory=list)
    protocol: str = "HTTPS"
    encrypted: bool = True
    crosses_boundary: bool = False
    description: str = ""


# Global state
assets: Dict[str, Asset] = {}
flows: Dict[str, DataFlow] = {}


def register_tools(mcp):
    """Register asset flow analyzer tools with the MCP server."""

    @mcp.tool()
    async def add_asset(
        id: str,
        name: str,
        type: str = "data",
        sensitivity: str = "internal",
        owner: Optional[str] = None,
        description: str = "",
    ) -> str:
        """Add a sensitive asset to track.

        Assets are the valuable data and resources that need protection.
        Examples: user PII, payment data, API keys, session tokens.

        Args:
            id: Unique identifier (e.g., "asset-001")
            name: Asset name (e.g., "User PII", "Payment Card Data")
            type: Asset type — data, credential, key, token, pii, phi, financial
            sensitivity: Sensitivity — public, internal, confidential, restricted
            owner: Who owns/manages this asset
            description: What this asset contains

        Returns:
            Confirmation with asset details
        """
        if id in assets:
            return f"❌ Asset '{id}' already exists."

        asset = Asset(
            id=id, name=name, type=type,
            sensitivity=sensitivity, owner=owner, description=description,
        )
        assets[id] = asset
        logger.info(f"Added asset: {id} ({name})")

        return (
            f"✅ Asset added:\n"
            f"- **ID:** {id}\n"
            f"- **Name:** {name}\n"
            f"- **Type:** {type}\n"
            f"- **Sensitivity:** {sensitivity}\n"
            f"- **Owner:** {owner or 'Not assigned'}\n"
            f"\nTotal assets: {len(assets)}"
        )

    @mcp.tool()
    async def list_assets() -> str:
        """List all tracked assets.

        Returns:
            Markdown table of all assets
        """
        if not assets:
            return "No assets defined. Use `add_asset` to register sensitive assets."

        result = "# Assets\n\n"
        result += "| ID | Name | Type | Sensitivity | Owner |\n"
        result += "|----|------|------|-------------|-------|\n"

        for a in assets.values():
            result += f"| {a.id} | {a.name} | {a.type} | {a.sensitivity} | {a.owner or '-'} |\n"

        result += f"\n**Total:** {len(assets)} assets"
        return result

    @mcp.tool()
    async def delete_asset(id: str) -> str:
        """Delete an asset.

        Args:
            id: Asset ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in assets:
            return f"❌ Asset '{id}' not found. Available: {list(assets.keys())}"

        del assets[id]
        logger.info(f"Deleted asset: {id}")
        return f"✅ Asset '{id}' deleted. Remaining: {len(assets)}"

    @mcp.tool()
    async def add_flow(
        id: str,
        name: str,
        source_id: str,
        target_id: str,
        asset_ids: Optional[List[str]] = None,
        protocol: str = "HTTPS",
        encrypted: bool = True,
        crosses_boundary: bool = False,
        description: str = "",
    ) -> str:
        """Add a data flow between components.

        Data flows track how assets move through the system. Flows that
        cross trust boundaries are especially important for threat analysis.

        Args:
            id: Unique identifier (e.g., "flow-001")
            name: Flow name (e.g., "User login request")
            source_id: Source component ID
            target_id: Target component ID
            asset_ids: List of asset IDs carried in this flow
            protocol: Communication protocol
            encrypted: Whether the flow is encrypted
            crosses_boundary: Whether this flow crosses a trust boundary
            description: What data flows and why

        Returns:
            Confirmation with flow details
        """
        if id in flows:
            return f"❌ Flow '{id}' already exists."

        flow = DataFlow(
            id=id, name=name, source_id=source_id, target_id=target_id,
            asset_ids=asset_ids or [], protocol=protocol,
            encrypted=encrypted, crosses_boundary=crosses_boundary,
            description=description,
        )
        flows[id] = flow
        logger.info(f"Added flow: {id} ({name})")

        return (
            f"✅ Data flow added:\n"
            f"- **ID:** {id}\n"
            f"- **Name:** {name}\n"
            f"- **Path:** {source_id} → {target_id}\n"
            f"- **Assets:** {', '.join(asset_ids) if asset_ids else 'None'}\n"
            f"- **Protocol:** {protocol}\n"
            f"- **Encrypted:** {'Yes' if encrypted else 'No ⚠️'}\n"
            f"- **Crosses boundary:** {'Yes ⚠️' if crosses_boundary else 'No'}\n"
            f"\nTotal flows: {len(flows)}"
        )

    @mcp.tool()
    async def list_flows() -> str:
        """List all data flows.

        Returns:
            Markdown table of all data flows
        """
        if not flows:
            return "No data flows defined. Use `add_flow` to map data flows."

        result = "# Data Flows\n\n"
        result += "| ID | Name | Source → Target | Encrypted | Boundary |\n"
        result += "|----|------|----------------|-----------|----------|\n"

        for f in flows.values():
            enc = "Yes" if f.encrypted else "⚠️ No"
            boundary = "⚠️ Yes" if f.crosses_boundary else "No"
            result += f"| {f.id} | {f.name} | {f.source_id} → {f.target_id} | {enc} | {boundary} |\n"

        result += f"\n**Total:** {len(flows)} data flows"
        boundary_flows = sum(1 for f in flows.values() if f.crosses_boundary)
        if boundary_flows:
            result += f" ({boundary_flows} cross trust boundaries)"

        return result

    @mcp.tool()
    async def delete_flow(id: str) -> str:
        """Delete a data flow.

        Args:
            id: Flow ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in flows:
            return f"❌ Flow '{id}' not found. Available: {list(flows.keys())}"

        del flows[id]
        logger.info(f"Deleted flow: {id}")
        return f"✅ Flow '{id}' deleted. Remaining: {len(flows)}"

    @mcp.tool()
    async def clear_asset_flows() -> str:
        """Clear all assets and data flows.

        Returns:
            Confirmation that all asset/flow data was cleared
        """
        global assets, flows
        count = len(assets) + len(flows)
        assets = {}
        flows = {}
        logger.info("Assets and flows cleared")
        return f"✅ Assets and flows cleared. Removed {count} items."
