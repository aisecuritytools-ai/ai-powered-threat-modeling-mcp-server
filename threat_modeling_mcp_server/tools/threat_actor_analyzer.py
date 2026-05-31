"""Threat Actor Analyzer — manages threat actor profiles.

Threat actors represent the adversaries who might attack the system.
Understanding their motivations, capabilities, and likely attack vectors
helps prioritize threats and mitigations.
"""

from typing import Dict, Optional, List
from pydantic import BaseModel, Field
from loguru import logger


class ThreatActor(BaseModel):
    """A threat actor profile."""
    id: str
    name: str
    type: str = "external"  # external, insider, nation_state, organized_crime, hacktivist, script_kiddie
    motivation: str = ""
    capability: str = "medium"  # low, medium, high, advanced
    intent: str = ""
    target_assets: List[str] = Field(default_factory=list)
    attack_vectors: List[str] = Field(default_factory=list)
    description: str = ""


# Global state
threat_actors: Dict[str, ThreatActor] = {}


def register_tools(mcp):
    """Register threat actor analyzer tools with the MCP server."""

    @mcp.tool()
    async def add_threat_actor(
        id: str,
        name: str,
        type: str = "external",
        motivation: str = "",
        capability: str = "medium",
        intent: str = "",
        target_assets: Optional[List[str]] = None,
        attack_vectors: Optional[List[str]] = None,
        description: str = "",
    ) -> str:
        """Add a threat actor profile.

        Threat actors are adversaries who might target the system. Define their
        type, motivation, capability level, and likely attack vectors.

        Args:
            id: Unique identifier (e.g., "ta-001")
            name: Name/label for the actor (e.g., "External Attacker", "Malicious Insider")
            type: Actor type — external, insider, nation_state, organized_crime,
                  hacktivist, script_kiddie
            motivation: What drives this actor (e.g., "Financial gain", "Espionage")
            capability: Capability level — low, medium, high, advanced
            intent: What they want to achieve
            target_assets: List of assets they'd target
            attack_vectors: Likely attack methods
            description: Additional context

        Returns:
            Confirmation with actor details
        """
        if id in threat_actors:
            return f"❌ Threat actor '{id}' already exists. Use update_threat_actor to modify."

        actor = ThreatActor(
            id=id,
            name=name,
            type=type,
            motivation=motivation,
            capability=capability,
            intent=intent,
            target_assets=target_assets or [],
            attack_vectors=attack_vectors or [],
            description=description,
        )
        threat_actors[id] = actor
        logger.info(f"Added threat actor: {id} ({name})")

        return (
            f"✅ Threat actor added:\n"
            f"- **ID:** {id}\n"
            f"- **Name:** {name}\n"
            f"- **Type:** {type}\n"
            f"- **Motivation:** {motivation or 'Not specified'}\n"
            f"- **Capability:** {capability}\n"
            f"- **Intent:** {intent or 'Not specified'}\n"
            f"- **Target assets:** {', '.join(target_assets) if target_assets else 'Not specified'}\n"
            f"- **Attack vectors:** {', '.join(attack_vectors) if attack_vectors else 'Not specified'}\n"
            f"\nTotal threat actors: {len(threat_actors)}"
        )

    @mcp.tool()
    async def update_threat_actor(
        id: str,
        name: Optional[str] = None,
        type: Optional[str] = None,
        motivation: Optional[str] = None,
        capability: Optional[str] = None,
        intent: Optional[str] = None,
        target_assets: Optional[List[str]] = None,
        attack_vectors: Optional[List[str]] = None,
        description: Optional[str] = None,
    ) -> str:
        """Update an existing threat actor profile.

        Args:
            id: Threat actor ID to update
            name: New name (optional)
            type: New type (optional)
            motivation: New motivation (optional)
            capability: New capability level (optional)
            intent: New intent (optional)
            target_assets: New target assets list (optional)
            attack_vectors: New attack vectors list (optional)
            description: New description (optional)

        Returns:
            Confirmation with updated details
        """
        if id not in threat_actors:
            return f"❌ Threat actor '{id}' not found. Available: {list(threat_actors.keys())}"

        actor = threat_actors[id]
        if name is not None:
            actor.name = name
        if type is not None:
            actor.type = type
        if motivation is not None:
            actor.motivation = motivation
        if capability is not None:
            actor.capability = capability
        if intent is not None:
            actor.intent = intent
        if target_assets is not None:
            actor.target_assets = target_assets
        if attack_vectors is not None:
            actor.attack_vectors = attack_vectors
        if description is not None:
            actor.description = description

        threat_actors[id] = actor
        logger.info(f"Updated threat actor: {id}")
        return f"✅ Threat actor '{id}' updated successfully."

    @mcp.tool()
    async def list_threat_actors() -> str:
        """List all threat actor profiles.

        Returns:
            Markdown table of all threat actors
        """
        if not threat_actors:
            return "No threat actors defined. Use `add_threat_actor` to create profiles."

        result = "# Threat Actors\n\n"
        result += "| ID | Name | Type | Capability | Motivation |\n"
        result += "|----|------|------|-----------|------------|\n"

        for actor in threat_actors.values():
            result += f"| {actor.id} | {actor.name} | {actor.type} | {actor.capability} | {actor.motivation or '-'} |\n"

        result += f"\n**Total:** {len(threat_actors)} threat actors"
        return result

    @mcp.tool()
    async def delete_threat_actor(id: str) -> str:
        """Delete a threat actor profile.

        Args:
            id: Threat actor ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in threat_actors:
            return f"❌ Threat actor '{id}' not found. Available: {list(threat_actors.keys())}"

        del threat_actors[id]
        logger.info(f"Deleted threat actor: {id}")
        return f"✅ Threat actor '{id}' deleted. Remaining: {len(threat_actors)}"

    @mcp.tool()
    async def analyze_threat_actors() -> str:
        """Analyze the current threat actor landscape.

        Provides a summary analysis of all defined threat actors, their
        combined capabilities, and recommended focus areas.

        Returns:
            Analysis of the threat actor landscape
        """
        if not threat_actors:
            return "No threat actors to analyze. Add threat actors first."

        result = "# Threat Actor Analysis\n\n"
        result += f"**Total actors:** {len(threat_actors)}\n\n"

        # Capability distribution
        capabilities = {}
        for actor in threat_actors.values():
            capabilities[actor.capability] = capabilities.get(actor.capability, 0) + 1

        result += "## Capability Distribution\n\n"
        for cap, count in sorted(capabilities.items()):
            result += f"- **{cap}:** {count} actor(s)\n"

        # Type distribution
        types = {}
        for actor in threat_actors.values():
            types[actor.type] = types.get(actor.type, 0) + 1

        result += "\n## Actor Types\n\n"
        for t, count in sorted(types.items()):
            result += f"- **{t}:** {count}\n"

        # Common attack vectors
        all_vectors = []
        for actor in threat_actors.values():
            all_vectors.extend(actor.attack_vectors)

        if all_vectors:
            result += "\n## Common Attack Vectors\n\n"
            vector_counts = {}
            for v in all_vectors:
                vector_counts[v] = vector_counts.get(v, 0) + 1
            for vector, count in sorted(vector_counts.items(), key=lambda x: -x[1]):
                result += f"- {vector} ({count} actor(s))\n"

        # Target assets
        all_targets = []
        for actor in threat_actors.values():
            all_targets.extend(actor.target_assets)

        if all_targets:
            result += "\n## Targeted Assets\n\n"
            target_counts = {}
            for t in all_targets:
                target_counts[t] = target_counts.get(t, 0) + 1
            for target, count in sorted(target_counts.items(), key=lambda x: -x[1]):
                result += f"- {target} ({count} actor(s))\n"

        # Recommendations
        result += "\n## Recommendations\n\n"
        has_advanced = any(a.capability in ("high", "advanced") for a in threat_actors.values())
        has_insider = any(a.type == "insider" for a in threat_actors.values())

        if has_advanced:
            result += "- ⚠️ Advanced threat actors present — implement defense-in-depth\n"
            result += "- Consider threat intelligence feeds and proactive monitoring\n"
        if has_insider:
            result += "- ⚠️ Insider threats identified — implement least privilege and monitoring\n"
            result += "- Consider data loss prevention (DLP) controls\n"
        if not has_advanced and not has_insider:
            result += "- Standard security controls should address identified actors\n"
            result += "- Focus on common attack vector mitigations\n"

        return result

    @mcp.tool()
    async def reset_threat_actors() -> str:
        """Reset all threat actor profiles.

        Returns:
            Confirmation that all actors were removed
        """
        global threat_actors
        count = len(threat_actors)
        threat_actors = {}
        logger.info("Threat actors reset")
        return f"✅ All threat actors cleared. Removed {count} profiles."
