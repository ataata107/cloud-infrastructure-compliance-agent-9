"""Sample infrastructure configurations for demonstration and testing."""
from app.models import ResourceConfig, ResourceType

SAMPLE_RESOURCES: list[ResourceConfig] = [
    # --- NETWORK ---
    ResourceConfig(
        id="sg-prod-web-001",
        name="prod-web-security-group",
        type=ResourceType.NETWORK,
        region="us-east-1",
        properties={
            "ingress_rules": [
                {"port": "22", "cidr": "0.0.0.0/0", "protocol": "tcp"},  # VIOLATION: NET-001
                {"port": "443", "cidr": "0.0.0.0/0", "protocol": "tcp"},
                {"port": "80", "cidr": "0.0.0.0/0", "protocol": "tcp"},
            ],
            "flow_logs_enabled": False,  # VIOLATION: NET-003
        },
        tags={"Environment": "production", "Team": "platform"},
    ),
    ResourceConfig(
        id="sg-dev-bastion-001",
        name="dev-bastion-security-group",
        type=ResourceType.NETWORK,
        region="us-east-1",
        properties={
            "ingress_rules": [
                {"port": "22", "cidr": "10.0.0.0/8", "protocol": "tcp"},  # OK - restricted
                {"port": "443", "cidr": "0.0.0.0/0", "protocol": "tcp"},
            ],
            "flow_logs_enabled": True,  # OK
        },
        tags={"Environment": "development", "Team": "platform"},
    ),
    # --- STORAGE ---
    ResourceConfig(
        id="s3-data-lake-prod",
        name="corp-data-lake-prod",
        type=ResourceType.STORAGE,
        region="us-east-1",
        properties={
            "encrypted": False,            # VIOLATION: STG-002
            "block_public_access": False,  # VIOLATION: STG-001
        },
        tags={"Environment": "production", "DataClassification": "sensitive"},
    ),
    ResourceConfig(
        id="s3-static-assets",
        name="corp-static-cdn-assets",
        type=ResourceType.STORAGE,
        region="us-east-1",
        properties={
            "encrypted": True,            # OK
            "block_public_access": True,  # OK
        },
        tags={"Environment": "production", "DataClassification": "public"},
    ),
    # --- DATABASE ---
    ResourceConfig(
        id="rds-prod-postgres-001",
        name="prod-postgres-primary",
        type=ResourceType.DATABASE,
        region="us-east-1",
        properties={
            "publicly_accessible": True,   # VIOLATION: DB-001
            "storage_encrypted": False,    # VIOLATION: DB-002
            "backup_retention_days": 3,    # VIOLATION: DB-003
            "engine": "postgres",
            "multi_az": False,
        },
        tags={"Environment": "production", "Team": "backend"},
    ),
    ResourceConfig(
        id="rds-dev-mysql-001",
        name="dev-mysql-instance",
        type=ResourceType.DATABASE,
        region="us-east-1",
        properties={
            "publicly_accessible": False,  # OK
            "storage_encrypted": True,     # OK
            "backup_retention_days": 7,    # OK
            "engine": "mysql",
        },
        tags={"Environment": "development"},
    ),
    # --- COMPUTE ---
    ResourceConfig(
        id="ec2-prod-app-001",
        name="prod-app-server-01",
        type=ResourceType.COMPUTE,
        region="us-east-1",
        properties={
            "metadata_options": {"http_tokens": "optional"},  # VIOLATION: CMT-001
            "associate_public_ip": True,                      # VIOLATION: CMT-002
            "instance_type": "t3.large",
        },
        tags={"Environment": "production", "Team": "backend"},
    ),
    ResourceConfig(
        id="ec2-prod-worker-001",
        name="prod-worker-01",
        type=ResourceType.COMPUTE,
        region="us-east-1",
        properties={
            "metadata_options": {"http_tokens": "required"},  # OK
            "associate_public_ip": False,                     # OK
            "instance_type": "c5.xlarge",
        },
        tags={"Environment": "production"},
    ),
    # --- IAM ---
    ResourceConfig(
        id="iam-root-account",
        name="aws-root-account",
        type=ResourceType.IAM,
        region="global",
        properties={
            "mfa_enabled": False,  # VIOLATION: IAM-001
        },
        tags={},
    ),
    ResourceConfig(
        id="iam-deploy-role",
        name="ci-cd-deploy-role",
        type=ResourceType.IAM,
        region="global",
        properties={
            "mfa_enabled": True,  # OK
            "attached_policies": [
                {
                    "name": "DeployAdminPolicy",
                    "statements": [
                        # VIOLATION: IAM-002 - wildcard on all resources
                        {"effect": "Allow", "actions": ["*"], "resources": ["*"]},
                    ],
                }
            ],
        },
        tags={"Team": "devops"},
    ),
    # --- LOGGING ---
    ResourceConfig(
        id="cloudtrail-global",
        name="org-cloudtrail",
        type=ResourceType.LOGGING,
        region="global",
        properties={
            "enabled": True,               # OK
            "log_file_validation": False,  # VIOLATION: LOG-001
            "multi_region": True,
        },
        tags={"Team": "security"},
    ),
]
