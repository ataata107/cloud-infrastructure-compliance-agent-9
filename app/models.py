from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from enum import Enum
import uuid


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ResourceType(str, Enum):
    COMPUTE = "compute"
    STORAGE = "storage"
    NETWORK = "network"
    DATABASE = "database"
    IAM = "iam"
    LOGGING = "logging"


class ResourceConfig(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    type: ResourceType
    region: str = "us-east-1"
    properties: Dict[str, Any] = Field(default_factory=dict)
    tags: Dict[str, str] = Field(default_factory=dict)


class Policy(BaseModel):
    id: str
    name: str
    description: str
    resource_types: List[ResourceType]
    severity: Severity
    remediation: str
    tags: List[str] = Field(default_factory=list)


class Violation(BaseModel):
    resource_id: str
    resource_name: str
    resource_type: str
    policy_id: str
    policy_name: str
    severity: Severity
    description: str
    remediation: str


class ComplianceReport(BaseModel):
    scan_id: str
    timestamp: str
    total_resources: int
    compliant_resources: int
    violation_count: int
    violations: List[Violation]
    severity_counts: Dict[str, int]
    summary: str
    recommendations: List[str]
    immediate_actions: List[str] = Field(default_factory=list)


class AnalysisRequest(BaseModel):
    resources: List[ResourceConfig]
    scan_id: Optional[str] = None
