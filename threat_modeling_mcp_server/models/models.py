"""Core data models for threat modeling business context."""

from enum import Enum
from typing import Optional, List
from pydantic import BaseModel, Field


class IndustrySector(str, Enum):
    TECHNOLOGY = "technology"
    FINANCE = "finance"
    HEALTHCARE = "healthcare"
    RETAIL = "retail"
    TRAVEL = "travel"
    GOVERNMENT = "government"
    EDUCATION = "education"
    MANUFACTURING = "manufacturing"
    ENERGY = "energy"
    TELECOMMUNICATIONS = "telecommunications"
    OTHER = "other"


class DataSensitivity(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    TOP_SECRET = "top_secret"


class DeploymentModel(str, Enum):
    ON_PREMISE = "on_premise"
    CLOUD_PUBLIC = "cloud_public"
    CLOUD_PRIVATE = "cloud_private"
    HYBRID = "hybrid"
    MULTI_CLOUD = "multi_cloud"
    EDGE = "edge"


class ComplianceFramework(str, Enum):
    GDPR = "gdpr"
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"
    SOC2 = "soc2"
    ISO27001 = "iso27001"
    NIST = "nist"
    SOX = "sox"
    CCPA = "ccpa"
    NONE = "none"


class ComponentType(str, Enum):
    WEB_APP = "web_application"
    API = "api"
    DATABASE = "database"
    MESSAGE_QUEUE = "message_queue"
    CACHE = "cache"
    LOAD_BALANCER = "load_balancer"
    CDN = "cdn"
    IDENTITY_PROVIDER = "identity_provider"
    STORAGE = "storage"
    SERVERLESS = "serverless"
    CONTAINER = "container"
    EXTERNAL_SERVICE = "external_service"


class StrideCategory(str, Enum):
    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFORMATION_DISCLOSURE = "information_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    MINIMAL = "minimal"


class BusinessContext(BaseModel):
    """Business context for the system being threat modeled."""
    description: str = ""
    industry: Optional[IndustrySector] = None
    data_sensitivity: Optional[DataSensitivity] = None
    deployment_model: Optional[DeploymentModel] = None
    compliance_frameworks: List[ComplianceFramework] = Field(default_factory=list)
    user_count: Optional[str] = None
    geographic_scope: Optional[str] = None
    critical_assets: List[str] = Field(default_factory=list)


class Assumption(BaseModel):
    """An assumption made during threat modeling."""
    id: str
    description: str
    category: str = "general"
    impact: Optional[str] = None
    validated: bool = False
