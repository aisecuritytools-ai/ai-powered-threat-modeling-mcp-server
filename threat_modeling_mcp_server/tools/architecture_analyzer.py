"""Architecture Analyzer — CRUD for components, connections, and data stores.

Manages the technical architecture of the system being threat modeled.
Components, connections, and data stores form the foundation for
identifying attack surfaces and data flows.
"""

from typing import Dict, Optional
from loguru import logger

from threat_modeling_mcp_server.models.models import ComponentType
from threat_modeling_mcp_server.models.architecture_models import Component, Connection, DataStore
from threat_modeling_mcp_server.validation.enum_validator import validate_enum

# Global state
components: Dict[str, Component] = {}
connections: Dict[str, Connection] = {}
data_stores: Dict[str, DataStore] = {}


def register_tools(mcp):
    """Register architecture analyzer tools with the MCP server."""

    # ─── Component Tools ────────────────────────────────────────────────────────

    @mcp.tool()
    async def add_component(
        id: str,
        name: str,
        type: str,
        description: str = "",
        technology: Optional[str] = None,
        exposed_externally: bool = False,
        authentication_required: bool = True,
        trust_zone: Optional[str] = None,
    ) -> str:
        """Add a system component to the architecture.

        Components are the building blocks of your system — web apps, APIs,
        databases, message queues, etc.

        Args:
            id: Unique identifier (e.g., "comp-001", "api-gateway")
            name: Human-readable name
            type: Component type — web_application, api, database, message_queue,
                  cache, load_balancer, cdn, identity_provider, storage,
                  serverless, container, external_service
            description: What this component does
            technology: Technology stack (e.g., "Node.js", "PostgreSQL")
            exposed_externally: Whether accessible from the internet
            authentication_required: Whether auth is needed to access
            trust_zone: Which trust zone this component belongs to

        Returns:
            Confirmation with component details
        """
        if id in components:
            return f"❌ Component '{id}' already exists. Use update_component to modify."

        validated_type = validate_enum(type, ComponentType, "component type")
        if validated_type is None:
            return f"❌ Invalid component type: '{type}'. Valid options: {[e.value for e in ComponentType]}"

        component = Component(
            id=id,
            name=name,
            type=validated_type,
            description=description,
            technology=technology,
            exposed_externally=exposed_externally,
            authentication_required=authentication_required,
            trust_zone=trust_zone,
        )
        components[id] = component
        logger.info(f"Added component: {id} ({name})")

        return (
            f"✅ Component added:\n"
            f"- **ID:** {id}\n"
            f"- **Name:** {name}\n"
            f"- **Type:** {validated_type.value}\n"
            f"- **Technology:** {technology or 'Not specified'}\n"
            f"- **Exposed externally:** {'Yes ⚠️' if exposed_externally else 'No'}\n"
            f"- **Auth required:** {'Yes' if authentication_required else 'No ⚠️'}\n"
            f"- **Trust zone:** {trust_zone or 'Not assigned'}\n"
            f"\nTotal components: {len(components)}"
        )

    @mcp.tool()
    async def update_component(
        id: str,
        name: Optional[str] = None,
        type: Optional[str] = None,
        description: Optional[str] = None,
        technology: Optional[str] = None,
        exposed_externally: Optional[bool] = None,
        authentication_required: Optional[bool] = None,
        trust_zone: Optional[str] = None,
    ) -> str:
        """Update an existing component.

        Args:
            id: Component ID to update
            name: New name (optional)
            type: New type (optional)
            description: New description (optional)
            technology: New technology (optional)
            exposed_externally: New external exposure flag (optional)
            authentication_required: New auth requirement (optional)
            trust_zone: New trust zone (optional)

        Returns:
            Confirmation with updated details
        """
        if id not in components:
            return f"❌ Component '{id}' not found. Available: {list(components.keys())}"

        comp = components[id]
        if name is not None:
            comp.name = name
        if type is not None:
            validated_type = validate_enum(type, ComponentType, "component type")
            if validated_type is None:
                return f"❌ Invalid component type: '{type}'. Valid: {[e.value for e in ComponentType]}"
            comp.type = validated_type
        if description is not None:
            comp.description = description
        if technology is not None:
            comp.technology = technology
        if exposed_externally is not None:
            comp.exposed_externally = exposed_externally
        if authentication_required is not None:
            comp.authentication_required = authentication_required
        if trust_zone is not None:
            comp.trust_zone = trust_zone

        components[id] = comp
        logger.info(f"Updated component: {id}")
        return f"✅ Component '{id}' updated successfully."

    @mcp.tool()
    async def list_components() -> str:
        """List all components in the architecture.

        Returns:
            Markdown table of all components
        """
        if not components:
            return "No components defined. Use `add_component` to add system components."

        result = "# Architecture Components\n\n"
        result += "| ID | Name | Type | Technology | External | Auth |\n"
        result += "|----|------|------|-----------|----------|------|\n"

        for c in components.values():
            ext = "⚠️ Yes" if c.exposed_externally else "No"
            auth = "Yes" if c.authentication_required else "⚠️ No"
            result += f"| {c.id} | {c.name} | {c.type.value} | {c.technology or '-'} | {ext} | {auth} |\n"

        result += f"\n**Total:** {len(components)} components"
        exposed = sum(1 for c in components.values() if c.exposed_externally)
        if exposed:
            result += f" ({exposed} externally exposed)"

        return result

    @mcp.tool()
    async def delete_component(id: str) -> str:
        """Delete a component from the architecture.

        Args:
            id: Component ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in components:
            return f"❌ Component '{id}' not found. Available: {list(components.keys())}"

        del components[id]
        logger.info(f"Deleted component: {id}")
        return f"✅ Component '{id}' deleted. Remaining: {len(components)}"

    # ─── Connection Tools ───────────────────────────────────────────────────────

    @mcp.tool()
    async def add_connection(
        id: str,
        source_id: str,
        target_id: str,
        protocol: str = "HTTPS",
        encrypted: bool = True,
        authentication: Optional[str] = None,
        description: str = "",
    ) -> str:
        """Add a connection between two components.

        Connections represent communication paths between components.
        Each connection should specify the protocol and security properties.

        Args:
            id: Unique identifier (e.g., "conn-001")
            source_id: Source component ID
            target_id: Target component ID
            protocol: Communication protocol (e.g., "HTTPS", "gRPC", "TCP")
            encrypted: Whether the connection is encrypted
            authentication: Authentication method (e.g., "JWT", "mTLS", "API Key")
            description: Description of what flows over this connection

        Returns:
            Confirmation with connection details
        """
        if id in connections:
            return f"❌ Connection '{id}' already exists. Use update_connection to modify."

        connection = Connection(
            id=id,
            source_id=source_id,
            target_id=target_id,
            protocol=protocol,
            encrypted=encrypted,
            authentication=authentication,
            description=description,
        )
        connections[id] = connection
        logger.info(f"Added connection: {id} ({source_id} → {target_id})")

        return (
            f"✅ Connection added:\n"
            f"- **ID:** {id}\n"
            f"- **Path:** {source_id} → {target_id}\n"
            f"- **Protocol:** {protocol}\n"
            f"- **Encrypted:** {'Yes' if encrypted else 'No ⚠️'}\n"
            f"- **Authentication:** {authentication or 'None ⚠️'}\n"
            f"\nTotal connections: {len(connections)}"
        )

    @mcp.tool()
    async def update_connection(
        id: str,
        source_id: Optional[str] = None,
        target_id: Optional[str] = None,
        protocol: Optional[str] = None,
        encrypted: Optional[bool] = None,
        authentication: Optional[str] = None,
        description: Optional[str] = None,
    ) -> str:
        """Update an existing connection.

        Args:
            id: Connection ID to update
            source_id: New source component (optional)
            target_id: New target component (optional)
            protocol: New protocol (optional)
            encrypted: New encryption flag (optional)
            authentication: New auth method (optional)
            description: New description (optional)

        Returns:
            Confirmation with updated details
        """
        if id not in connections:
            return f"❌ Connection '{id}' not found. Available: {list(connections.keys())}"

        conn = connections[id]
        if source_id is not None:
            conn.source_id = source_id
        if target_id is not None:
            conn.target_id = target_id
        if protocol is not None:
            conn.protocol = protocol
        if encrypted is not None:
            conn.encrypted = encrypted
        if authentication is not None:
            conn.authentication = authentication
        if description is not None:
            conn.description = description

        connections[id] = conn
        logger.info(f"Updated connection: {id}")
        return f"✅ Connection '{id}' updated successfully."

    @mcp.tool()
    async def list_connections() -> str:
        """List all connections in the architecture.

        Returns:
            Markdown table of all connections
        """
        if not connections:
            return "No connections defined. Use `add_connection` to define component connections."

        result = "# Architecture Connections\n\n"
        result += "| ID | Source → Target | Protocol | Encrypted | Auth |\n"
        result += "|----|----------------|----------|-----------|------|\n"

        for c in connections.values():
            enc = "Yes" if c.encrypted else "⚠️ No"
            auth = c.authentication or "⚠️ None"
            result += f"| {c.id} | {c.source_id} → {c.target_id} | {c.protocol} | {enc} | {auth} |\n"

        result += f"\n**Total:** {len(connections)} connections"
        unencrypted = sum(1 for c in connections.values() if not c.encrypted)
        if unencrypted:
            result += f" (⚠️ {unencrypted} unencrypted)"

        return result

    @mcp.tool()
    async def delete_connection(id: str) -> str:
        """Delete a connection from the architecture.

        Args:
            id: Connection ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in connections:
            return f"❌ Connection '{id}' not found. Available: {list(connections.keys())}"

        del connections[id]
        logger.info(f"Deleted connection: {id}")
        return f"✅ Connection '{id}' deleted. Remaining: {len(connections)}"

    # ─── Data Store Tools ───────────────────────────────────────────────────────

    @mcp.tool()
    async def add_data_store(
        id: str,
        name: str,
        type: str = "database",
        encrypted_at_rest: bool = True,
        data_classification: str = "internal",
        backup_enabled: bool = True,
        description: str = "",
    ) -> str:
        """Add a data store to the architecture.

        Data stores hold persistent data — databases, file systems, caches,
        object storage, etc.

        Args:
            id: Unique identifier (e.g., "ds-001", "user-db")
            name: Human-readable name
            type: Store type — database, file_system, cache, object_storage
            encrypted_at_rest: Whether data is encrypted at rest
            data_classification: Data classification — public, internal,
                                 confidential, restricted
            backup_enabled: Whether backups are configured
            description: What data is stored here

        Returns:
            Confirmation with data store details
        """
        if id in data_stores:
            return f"❌ Data store '{id}' already exists. Use update_data_store to modify."

        store = DataStore(
            id=id,
            name=name,
            type=type,
            encrypted_at_rest=encrypted_at_rest,
            data_classification=data_classification,
            backup_enabled=backup_enabled,
            description=description,
        )
        data_stores[id] = store
        logger.info(f"Added data store: {id} ({name})")

        return (
            f"✅ Data store added:\n"
            f"- **ID:** {id}\n"
            f"- **Name:** {name}\n"
            f"- **Type:** {type}\n"
            f"- **Encrypted at rest:** {'Yes' if encrypted_at_rest else 'No ⚠️'}\n"
            f"- **Classification:** {data_classification}\n"
            f"- **Backups:** {'Yes' if backup_enabled else 'No ⚠️'}\n"
            f"\nTotal data stores: {len(data_stores)}"
        )

    @mcp.tool()
    async def update_data_store(
        id: str,
        name: Optional[str] = None,
        type: Optional[str] = None,
        encrypted_at_rest: Optional[bool] = None,
        data_classification: Optional[str] = None,
        backup_enabled: Optional[bool] = None,
        description: Optional[str] = None,
    ) -> str:
        """Update an existing data store.

        Args:
            id: Data store ID to update
            name: New name (optional)
            type: New type (optional)
            encrypted_at_rest: New encryption flag (optional)
            data_classification: New classification (optional)
            backup_enabled: New backup flag (optional)
            description: New description (optional)

        Returns:
            Confirmation with updated details
        """
        if id not in data_stores:
            return f"❌ Data store '{id}' not found. Available: {list(data_stores.keys())}"

        store = data_stores[id]
        if name is not None:
            store.name = name
        if type is not None:
            store.type = type
        if encrypted_at_rest is not None:
            store.encrypted_at_rest = encrypted_at_rest
        if data_classification is not None:
            store.data_classification = data_classification
        if backup_enabled is not None:
            store.backup_enabled = backup_enabled
        if description is not None:
            store.description = description

        data_stores[id] = store
        logger.info(f"Updated data store: {id}")
        return f"✅ Data store '{id}' updated successfully."

    @mcp.tool()
    async def list_data_stores() -> str:
        """List all data stores in the architecture.

        Returns:
            Markdown table of all data stores
        """
        if not data_stores:
            return "No data stores defined. Use `add_data_store` to register data stores."

        result = "# Data Stores\n\n"
        result += "| ID | Name | Type | Encrypted | Classification | Backups |\n"
        result += "|----|------|------|-----------|----------------|--------|\n"

        for ds in data_stores.values():
            enc = "Yes" if ds.encrypted_at_rest else "⚠️ No"
            bkp = "Yes" if ds.backup_enabled else "⚠️ No"
            result += f"| {ds.id} | {ds.name} | {ds.type} | {enc} | {ds.data_classification} | {bkp} |\n"

        result += f"\n**Total:** {len(data_stores)} data stores"
        return result

    @mcp.tool()
    async def delete_data_store(id: str) -> str:
        """Delete a data store from the architecture.

        Args:
            id: Data store ID to delete

        Returns:
            Confirmation of deletion
        """
        if id not in data_stores:
            return f"❌ Data store '{id}' not found. Available: {list(data_stores.keys())}"

        del data_stores[id]
        logger.info(f"Deleted data store: {id}")
        return f"✅ Data store '{id}' deleted. Remaining: {len(data_stores)}"

    @mcp.tool()
    async def clear_architecture() -> str:
        """Clear all architecture data (components, connections, data stores).

        Returns:
            Confirmation that all architecture data was cleared
        """
        global components, connections, data_stores
        count = len(components) + len(connections) + len(data_stores)
        components = {}
        connections = {}
        data_stores = {}
        logger.info("Architecture cleared")
        return f"✅ Architecture cleared. Removed {count} items (components, connections, data stores)."
