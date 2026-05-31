"""Assumption Manager — CRUD operations for threat modeling assumptions.

Assumptions document things we believe to be true but haven't verified.
They are critical for understanding the threat model's limitations.
"""

from typing import Dict, Optional
from loguru import logger

from threat_modeling_mcp_server.models.models import Assumption

# Global state
assumptions: Dict[str, Assumption] = {}


def register_tools(mcp):
    """Register assumption management tools with the MCP server."""

    @mcp.tool()
    async def add_assumption(
        id: str,
        description: str,
        category: str = "general",
        impact: Optional[str] = None,
        validated: bool = False,
    ) -> str:
        """Add a new assumption to the threat model.

        Assumptions document things believed to be true but not yet verified.
        They help scope the threat model and identify areas needing validation.

        Args:
            id: Unique identifier for the assumption (e.g., "A-001")
            description: What is being assumed
            category: Category — general, technical, business, compliance, operational
            impact: What happens if this assumption is wrong
            validated: Whether this assumption has been confirmed

        Returns:
            Confirmation message with assumption details
        """
        if id in assumptions:
            return f"❌ Assumption '{id}' already exists. Use update_assumption to modify it."

        assumption = Assumption(
            id=id,
            description=description,
            category=category,
            impact=impact,
            validated=validated,
        )
        assumptions[id] = assumption
        logger.info(f"Added assumption: {id}")

        return (
            f"✅ Assumption added:\n"
            f"- **ID:** {id}\n"
            f"- **Description:** {description}\n"
            f"- **Category:** {category}\n"
            f"- **Impact if wrong:** {impact or 'Not specified'}\n"
            f"- **Validated:** {'Yes' if validated else 'No'}\n"
            f"\nTotal assumptions: {len(assumptions)}"
        )

    @mcp.tool()
    async def list_assumptions() -> str:
        """List all assumptions in the threat model.

        Returns:
            Markdown table of all assumptions with their status
        """
        if not assumptions:
            return "No assumptions recorded yet. Use `add_assumption` to document assumptions."

        result = "# Assumptions\n\n"
        result += "| ID | Description | Category | Validated |\n"
        result += "|----|-------------|----------|----------|\n"

        for a in assumptions.values():
            validated = "✅" if a.validated else "❌"
            result += f"| {a.id} | {a.description} | {a.category} | {validated} |\n"

        result += f"\n**Total:** {len(assumptions)} assumptions"
        unvalidated = sum(1 for a in assumptions.values() if not a.validated)
        if unvalidated:
            result += f" ({unvalidated} unvalidated)"

        return result

    @mcp.tool()
    async def get_assumption(id: str) -> str:
        """Get details of a specific assumption.

        Args:
            id: The assumption ID to retrieve

        Returns:
            Full details of the assumption
        """
        if id not in assumptions:
            return f"❌ Assumption '{id}' not found. Available: {list(assumptions.keys())}"

        a = assumptions[id]
        return (
            f"# Assumption: {a.id}\n\n"
            f"- **Description:** {a.description}\n"
            f"- **Category:** {a.category}\n"
            f"- **Impact if wrong:** {a.impact or 'Not specified'}\n"
            f"- **Validated:** {'Yes ✅' if a.validated else 'No ❌'}\n"
        )

    @mcp.tool()
    async def update_assumption(
        id: str,
        description: Optional[str] = None,
        category: Optional[str] = None,
        impact: Optional[str] = None,
        validated: Optional[bool] = None,
    ) -> str:
        """Update an existing assumption.

        Args:
            id: The assumption ID to update
            description: New description (optional)
            category: New category (optional)
            impact: New impact statement (optional)
            validated: New validation status (optional)

        Returns:
            Confirmation with updated assumption details
        """
        if id not in assumptions:
            return f"❌ Assumption '{id}' not found. Available: {list(assumptions.keys())}"

        a = assumptions[id]
        if description is not None:
            a.description = description
        if category is not None:
            a.category = category
        if impact is not None:
            a.impact = impact
        if validated is not None:
            a.validated = validated

        assumptions[id] = a
        logger.info(f"Updated assumption: {id}")

        return (
            f"✅ Assumption '{id}' updated:\n"
            f"- **Description:** {a.description}\n"
            f"- **Category:** {a.category}\n"
            f"- **Impact if wrong:** {a.impact or 'Not specified'}\n"
            f"- **Validated:** {'Yes' if a.validated else 'No'}\n"
        )

    @mcp.tool()
    async def delete_assumption(id: str) -> str:
        """Delete an assumption from the threat model.

        Args:
            id: The assumption ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in assumptions:
            return f"❌ Assumption '{id}' not found. Available: {list(assumptions.keys())}"

        del assumptions[id]
        logger.info(f"Deleted assumption: {id}")
        return f"✅ Assumption '{id}' deleted. Remaining: {len(assumptions)}"
