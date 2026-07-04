from typing import Optional, Callable, Dict
from app.models import Policy, ResourceType, Severity, ResourceConfig

COMPLIANCE_POLICIES: list[Policy] = [
    Policy(
        id="NET-001",
        name="Unrestricted SSH Access",
        description="Security groups must not allow unrestricted inbound SSH (port 22) from 0.0.0.0/0 or ::/0. Open SSH exposes instances to brute-force and credential-stuffing attacks.",
        resource_types=[ResourceType.NETWORK],
        severity=Severity.CRITICAL,
        remediation="Restrict SSH to known IP CIDR ranges, use a bastion host pattern, or replace SSH with Session Manager.",
        tags=["network", "ssh", "security-group", "internet-exposure"],
    ),
    Policy(
        id="NET-002",
        name="Unrestricted RDP Access",
        description="Security groups must not allow unrestricted inbound RDP (port 3389) from 0.0.0.0/0. Open RDP is a primary vector for ransomware attacks.",
        resource_types=[ResourceType.NETWORK],
        severity=Severity.CRITICAL,
        remediation="Restrict RDP access to known IP ranges or route through a VPN gateway.",
        tags=["network", "rdp", "security-group", "internet-exposure"],
    ),
    Policy(
        id="NET-003",
        name="VPC Flow Logs Disabled",
        description="VPC flow logs provide network-level visibility and are required for forensic investigation and anomaly detection.",
        resource_types=[ResourceType.NETWORK, ResourceType.LOGGING],
        severity=Severity.MEDIUM,
        remediation="Enable VPC flow logs and configure delivery to CloudWatch Logs or S3 with appropriate retention.",
        tags=["network", "vpc", "flow-logs", "logging"],
    ),
    Policy(
        id="STG-001",
        name="S3 Public Access Not Blocked",
        description="S3 buckets must have all four Block Public Access settings enabled to prevent inadvertent data exposure.",
        resource_types=[ResourceType.STORAGE],
        severity=Severity.HIGH,
        remediation="Enable S3 Block Public Access at the bucket level. For account-wide enforcement, also enable account-level Block Public Access.",
        tags=["storage", "s3", "public-access", "data-exposure"],
    ),
    Policy(
        id="STG-002",
        name="Storage Not Encrypted at Rest",
        description="All storage volumes and buckets must be encrypted at rest using AES-256 or a KMS-managed key to protect data confidentiality.",
        resource_types=[ResourceType.STORAGE],
        severity=Severity.HIGH,
        remediation="Enable server-side encryption (SSE-S3, SSE-KMS, or SSE-C) on the storage resource.",
        tags=["storage", "encryption", "kms", "data-at-rest"],
    ),
    Policy(
        id="DB-001",
        name="Database Publicly Accessible",
        description="Database instances must not be directly reachable from the public internet. All database traffic should flow through application tier.",
        resource_types=[ResourceType.DATABASE],
        severity=Severity.CRITICAL,
        remediation="Set publicly_accessible=false and ensure the database is in a private subnet with no internet gateway route.",
        tags=["database", "rds", "public-access", "internet-exposure"],
    ),
    Policy(
        id="DB-002",
        name="Database Not Encrypted at Rest",
        description="Database storage must be encrypted at rest to protect sensitive data in case of physical media compromise.",
        resource_types=[ResourceType.DATABASE],
        severity=Severity.HIGH,
        remediation="Enable storage encryption when provisioning the database. For existing unencrypted instances, take a snapshot and restore with encryption.",
        tags=["database", "encryption", "kms", "data-at-rest"],
    ),
    Policy(
        id="DB-003",
        name="Insufficient Backup Retention",
        description="Database instances must have automated backup retention of at least 7 days to support recovery from logical corruption or accidental deletion.",
        resource_types=[ResourceType.DATABASE],
        severity=Severity.MEDIUM,
        remediation="Set backup_retention_period to at least 7 days. For critical databases consider 30+ days.",
        tags=["database", "backup", "recovery", "rpo"],
    ),
    Policy(
        id="CMT-001",
        name="IMDSv2 Not Required",
        description="EC2 instances must require IMDSv2 (token-based IMDS) to prevent SSRF attacks from gaining access to instance credentials.",
        resource_types=[ResourceType.COMPUTE],
        severity=Severity.HIGH,
        remediation="Set metadata_options.http_tokens=required on the instance. Update instance metadata SDK calls to use token-based requests.",
        tags=["compute", "imdsv2", "ssrf", "credentials"],
    ),
    Policy(
        id="CMT-002",
        name="Public IP on Production Instance",
        description="Production EC2 instances should not have public IP addresses. Outbound internet access should use NAT Gateway.",
        resource_types=[ResourceType.COMPUTE],
        severity=Severity.MEDIUM,
        remediation="Disable auto-assign public IP on the subnet or instance. Use NAT Gateway for outbound connectivity and ALB/NLB for inbound.",
        tags=["compute", "public-ip", "network", "production"],
    ),
    Policy(
        id="IAM-001",
        name="MFA Not Enabled",
        description="All IAM users and the root account must have MFA enabled. MFA is the single most effective control against credential compromise.",
        resource_types=[ResourceType.IAM],
        severity=Severity.CRITICAL,
        remediation="Enable virtual or hardware MFA for all human IAM users. For root, use a hardware MFA device.",
        tags=["iam", "mfa", "authentication", "credential-protection"],
    ),
    Policy(
        id="IAM-002",
        name="Wildcard IAM Permissions",
        description="IAM policies must follow least-privilege and must not grant Action:* on Resource:* in Allow statements.",
        resource_types=[ResourceType.IAM],
        severity=Severity.HIGH,
        remediation="Replace wildcard permissions with specific actions and resources. Use IAM Access Analyzer to identify unused permissions.",
        tags=["iam", "least-privilege", "wildcard", "overpermissioned"],
    ),
    Policy(
        id="LOG-001",
        name="CloudTrail Not Enabled",
        description="CloudTrail must be enabled in all regions with log file validation to provide a complete audit trail of API activity.",
        resource_types=[ResourceType.LOGGING],
        severity=Severity.HIGH,
        remediation="Enable CloudTrail with multi-region support, S3 server-side encryption, and log file integrity validation.",
        tags=["logging", "cloudtrail", "audit", "api-activity"],
    ),
]

# Registry of check functions: policy_id -> callable
POLICY_CHECKS: Dict[str, Callable[[ResourceConfig], Optional[str]]] = {}


def _register(policy_id: str):
    def decorator(fn: Callable) -> Callable:
        POLICY_CHECKS[policy_id] = fn
        return fn
    return decorator


@_register("NET-001")
def _check_net_001(resource: ResourceConfig) -> Optional[str]:
    for rule in resource.properties.get("ingress_rules", []):
        if str(rule.get("port", "")) == "22" and rule.get("cidr") in ("0.0.0.0/0", "::/0"):
            return f"SSH (port 22) is open to {rule['cidr']}"
    return None


@_register("NET-002")
def _check_net_002(resource: ResourceConfig) -> Optional[str]:
    for rule in resource.properties.get("ingress_rules", []):
        if str(rule.get("port", "")) == "3389" and rule.get("cidr") in ("0.0.0.0/0", "::/0"):
            return f"RDP (port 3389) is open to {rule['cidr']}"
    return None


@_register("NET-003")
def _check_net_003(resource: ResourceConfig) -> Optional[str]:
    if not resource.properties.get("flow_logs_enabled", False):
        return "VPC flow logs are not enabled"
    return None


@_register("STG-001")
def _check_stg_001(resource: ResourceConfig) -> Optional[str]:
    if not resource.properties.get("block_public_access", False):
        return "Block Public Access is not enabled"
    return None


@_register("STG-002")
def _check_stg_002(resource: ResourceConfig) -> Optional[str]:
    if not resource.properties.get("encrypted", False):
        return "Storage is not encrypted at rest"
    return None


@_register("DB-001")
def _check_db_001(resource: ResourceConfig) -> Optional[str]:
    if resource.properties.get("publicly_accessible", False):
        return "Database is publicly accessible from the internet"
    return None


@_register("DB-002")
def _check_db_002(resource: ResourceConfig) -> Optional[str]:
    if not resource.properties.get("storage_encrypted", False):
        return "Database storage encryption is disabled"
    return None


@_register("DB-003")
def _check_db_003(resource: ResourceConfig) -> Optional[str]:
    retention = resource.properties.get("backup_retention_days", 0)
    if int(retention) < 7:
        return f"Backup retention is {retention} days (minimum: 7)"
    return None


@_register("CMT-001")
def _check_cmt_001(resource: ResourceConfig) -> Optional[str]:
    tokens = resource.properties.get("metadata_options", {}).get("http_tokens", "optional")
    if tokens != "required":
        return f"IMDSv2 is not enforced (http_tokens={tokens!r})"
    return None


@_register("CMT-002")
def _check_cmt_002(resource: ResourceConfig) -> Optional[str]:
    env = resource.tags.get("Environment", resource.tags.get("env", "production")).lower()
    if resource.properties.get("associate_public_ip", False) and env in ("production", "prod"):
        return "Production instance has a public IP address assigned"
    return None


@_register("IAM-001")
def _check_iam_001(resource: ResourceConfig) -> Optional[str]:
    if not resource.properties.get("mfa_enabled", False):
        return "MFA is not enabled"
    return None


@_register("IAM-002")
def _check_iam_002(resource: ResourceConfig) -> Optional[str]:
    for policy in resource.properties.get("attached_policies", []):
        for stmt in policy.get("statements", []):
            if (stmt.get("effect") == "Allow"
                    and "*" in stmt.get("actions", [])
                    and "*" in stmt.get("resources", [])):
                name = policy.get("name", "unknown")
                return f"Policy '{name}' grants Action:* on Resource:*"
    return None


@_register("LOG-001")
def _check_log_001(resource: ResourceConfig) -> Optional[str]:
    if not resource.properties.get("enabled", False):
        return "CloudTrail is not enabled"
    if not resource.properties.get("log_file_validation", False):
        return "CloudTrail log file integrity validation is disabled"
    return None
