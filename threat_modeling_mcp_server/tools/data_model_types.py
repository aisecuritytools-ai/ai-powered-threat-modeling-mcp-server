"""Data Model Types — returns enum values and model information.

Helps the AI assistant understand what values are valid for each field
without needing to guess or look up documentation.
"""

from loguru import logger

from threat_modeling_mcp_server.models.models import (
    IndustrySector,
    DataSensitivity,
    DeploymentModel,
    ComplianceFramework,
    ComponentType,
    StrideCategory,
    RiskLevel,
)

# Map of model names to their enum classes
DATA_MODELS = {
    "IndustrySector": IndustrySector,
    "DataSensitivity": DataSensitivity,
    "DeploymentModel": DeploymentModel,
    "ComplianceFramework": ComplianceFramework,
    "ComponentType": ComponentType,
    "StrideCategory": StrideCategory,
    "RiskLevel": RiskLevel,
}


def register_tools(mcp):
    """Register data model type tools with the MCP server."""

    @mcp.tool()
    async def get_data_model_types(model_name: str) -> str:
        """Get the valid enum values for a specific data model.

        Use this to discover what values are accepted for fields like
        industry, data_sensitivity, component type, STRIDE category, etc.

        Args:
            model_name: Name of the model — IndustrySector, DataSensitivity,
                        DeploymentModel, ComplianceFramework, ComponentType,
                        StrideCategory, RiskLevel

        Returns:
            List of valid values for the specified model
        """
        if model_name not in DATA_MODELS:
            available = ", ".join(DATA_MODELS.keys())
            return (
                f"❌ Unknown model: '{model_name}'\n\n"
                f"Available models: {available}\n\n"
                f"Use `list_data_models` to see all available models."
            )

        enum_class = DATA_MODELS[model_name]
        values = [e.value for e in enum_class]

        result = f"# {model_name}\n\n"
        result += f"Valid values ({len(values)}):\n\n"
        for value in values:
            result += f"- `{value}`\n"

        return result

    @mcp.tool()
    async def list_data_models() -> str:
        """List all available data models and their valid values.

        Returns a comprehensive reference of all enum types used in the
        threat modeling tools.

        Returns:
            All data models with their valid values
        """
        result = "# Data Model Reference\n\n"
        result += "Use these values when calling threat modeling tools.\n\n"

        for model_name, enum_class in DATA_MODELS.items():
            values = [e.value for e in enum_class]
            result += f"## {model_name}\n\n"
            for value in values:
                result += f"- `{value}`\n"
            result += "\n"

        return result
