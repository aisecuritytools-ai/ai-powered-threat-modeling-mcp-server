"""Threat and mitigation data models."""

from typing import Optional, List, Dict
from pydantic import BaseModel, Field
from .models import StrideCategory, RiskLevel


class Threat(BaseModel):
    """A security threat identified during STRIDE analysis."""
    id: str
    title: str
    stride_category: StrideCategory
    description: str = ""
    threatAction: str = ""
    threatImpact: str = ""
    statement: Optional[str] = None
    target_component: Optional[str] = None
    risk_level: RiskLevel = RiskLevel.MEDIUM
    likelihood: RiskLevel = RiskLevel.MEDIUM
    impact: RiskLevel = RiskLevel.MEDIUM
    cwe_id: Optional[str] = None
    mitigated: bool = False


class Mitigation(BaseModel):
    """A mitigation control for one or more threats."""
    id: str
    title: str
    content: str = ""
    implementation_details: Optional[str] = None
    priority: RiskLevel = RiskLevel.MEDIUM
    status: str = "proposed"  # proposed, in_progress, implemented, verified
    assigned_to: Optional[str] = None


class MitigationLink(BaseModel):
    """Links a mitigation to a threat."""
    mitigation_id: str
    threat_id: str


class ThreatModel(BaseModel):
    """Complete threat model export (Threat Composer compatible)."""
    name: str = "Threat Model"
    description: str = ""
    threats: List[Threat] = Field(default_factory=list)
    mitigations: List[Mitigation] = Field(default_factory=list)
    mitigation_links: List[MitigationLink] = Field(default_factory=list)
    assumptions: List[Dict] = Field(default_factory=list)
    metadata: Dict = Field(default_factory=dict)
