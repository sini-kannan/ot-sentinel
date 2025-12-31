from datetime import datetime
from typing import Dict, List, Optional
from pydantic import BaseModel, Field

class DeviceState(BaseModel):
    """Represents the state of an OT device at a specific point in time."""
    ip: str
    protocol: str
    vendor: Optional[str] = "Unknown"
    model: Optional[str] = "Generic"
    metadata: Dict[str, str] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.now)

class DriftResult(BaseModel):
    """Contains the details of a detected configuration drift."""
    ip: str
    field_name: str
    expected_value: str
    actual_value: str
    severity: str = "Medium"

class Vulnerability(BaseModel):
    """Standardized representation of a vulnerability."""
    cve_id: str
    description: str
    cvss_score: float
    affected_version: str

class AnalysisReport(BaseModel):
    """Consolidated report for a single device scan."""
    device: DeviceState
    drifts: List[DriftResult] = Field(default_factory=list)
    vulnerabilities: List[Vulnerability] = Field(default_factory=list)
    risk_score: float = 0.0
