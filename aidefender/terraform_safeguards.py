"""Explicit safeguards in AWS Terraform provider resource change records."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Safeguard:
    path: tuple[str, ...]
    insecure: tuple
    rule: str
    severity: str
    message: str
    remediation: str
    requires: tuple[str, str | bool] | None = None
    required_member: str | None = None


SAFEGUARDS = {
    "aws_ebs_encryption_by_default": (
        Safeguard(("enabled",), (False,), "TF-EBS-DEFAULT-ENCRYPTION-OFF", "medium",
                  "Default EBS encryption is explicitly disabled for this account and Region.",
                  "Enable default encryption and verify existing volume encryption separately."),
    ),
    "aws_ebs_volume": (
        Safeguard(("encrypted",), (False,), "TF-EBS-VOLUME-UNENCRYPTED", "high",
                  "The planned EBS volume is marked unencrypted.",
                  "Use encrypted volumes or migrate the existing volume using an encrypted snapshot."),
    ),
    "aws_ebs_snapshot_block_public_access": (
        Safeguard(("state",), ("unblocked",), "TF-EBS-SNAPSHOT-PUBLIC-BLOCK-OFF", "medium",
                  "The plan disables the regional block on public EBS snapshot sharing.",
                  "Use block-all-sharing where possible and audit existing snapshot grants."),
    ),
    "aws_efs_file_system": (
        Safeguard(("encrypted",), (False,), "TF-EFS-STORAGE-UNENCRYPTED", "high",
                  "The plan declares an EFS file system without storage encryption.",
                  "Use encrypted EFS storage and migrate data if the file system already exists."),
    ),
    "aws_db_instance": (
        Safeguard(("deletion_protection",), (False,), "TF-RDS-DELETION-PROTECTION-OFF", "low",
                  "The plan disables RDS deletion protection.",
                  "Enable deletion protection for databases that must survive accidental deletion."),
        Safeguard(("skip_final_snapshot",), (True,), "TF-RDS-FINAL-SNAPSHOT-SKIPPED", "medium",
                  "Terraform is configured to skip the final RDS snapshot at deletion.",
                  "Keep a final snapshot or verify an approved recovery copy before database deletion."),
    ),
    "aws_dynamodb_table": (
        Safeguard(("deletion_protection_enabled",), (False,), "TF-DYNAMODB-DELETION-PROTECTION-OFF", "low",
                  "The planned DynamoDB table lacks deletion protection.",
                  "Enable deletion protection for tables that must survive accidental deletion."),
        Safeguard(("point_in_time_recovery", "enabled"), (False,), "TF-DYNAMODB-PITR-OFF", "medium",
                  "The plan explicitly disables DynamoDB point-in-time recovery.",
                  "Enable point-in-time recovery or verify a backup policy meets the table's recovery requirements."),
    ),
    "aws_s3_bucket_versioning": (
        Safeguard(("versioning_configuration", "status"), ("Disabled", "Suspended"), "TF-S3-VERSIONING-OFF", "low",
                  "The planned S3 versioning configuration disables retention of new object versions.",
                  "Enable versioning for buckets that need rollback after deletes or overwrites; review backup and lifecycle settings."),
    ),
    "aws_s3_bucket_ownership_controls": (
        Safeguard(("rule", "object_ownership"), ("ObjectWriter",), "TF-S3-EXTERNAL-OBJECT-OWNERSHIP", "medium",
                  "The planned S3 ownership setting lets an uploading account own objects it writes.",
                  "Use BucketOwnerEnforced where ACL compatibility permits and review cross-account writer access."),
    ),
    "aws_ecr_repository": (
        Safeguard(("image_tag_mutability",), ("MUTABLE", "MUTABLE_WITH_EXCLUSION"), "TF-ECR-TAGS-MUTABLE", "low",
                  "The repository mode permits overwriting image tags outside any configured exclusion.",
                  "Use immutable release tags and pin deployment images by verified digest."),
    ),
    "aws_opensearch_domain": (
        Safeguard(("encrypt_at_rest", "enabled"), (False,), "TF-OPENSEARCH-STORAGE-UNENCRYPTED", "high",
                  "The planned OpenSearch domain disables storage encryption.",
                  "Use encrypted storage and review supported migration options."),
        Safeguard(("node_to_node_encryption", "enabled"), (False,), "TF-OPENSEARCH-NODE-ENCRYPTION-OFF", "high",
                  "The plan disables OpenSearch encryption between nodes.",
                  "Enable node-to-node encryption for the domain."),
        Safeguard(("domain_endpoint_options", "enforce_https"), (False,), "TF-OPENSEARCH-HTTPS-NOT-REQUIRED", "high",
                  "The planned OpenSearch endpoint does not require HTTPS.",
                  "Require HTTPS and migrate clients to supported TLS settings."),
        Safeguard(("domain_endpoint_options", "tls_security_policy"), ("Policy-Min-TLS-1-0-2019-07",),
                  "TF-OPENSEARCH-TLS10-ALLOWED", "medium",
                  "The planned OpenSearch TLS policy permits TLS 1.0.",
                  "Require a current TLS 1.2 or newer policy supported by all required clients."),
        Safeguard(("advanced_security_options", "enabled"), (False,), "TF-OPENSEARCH-FINE-GRAINED-ACCESS-OFF", "medium",
                  "The plan disables OpenSearch fine-grained access control.",
                  "Review IAM and network restrictions and enable role-based index access where needed."),
    ),
    "aws_elasticache_replication_group": (
        Safeguard(("at_rest_encryption_enabled",), (False,), "TF-ELASTICACHE-STORAGE-UNENCRYPTED", "medium",
                  "The planned ElastiCache replication group disables encryption at rest.",
                  "Use at-rest encryption for sensitive cache data and backups."),
        Safeguard(("transit_encryption_enabled",), (False,), "TF-ELASTICACHE-TRANSPORT-UNENCRYPTED", "high",
                  "The planned ElastiCache replication group does not enable encryption in transit.",
                  "Enable TLS and update clients to use authenticated encrypted connections."),
        Safeguard(("transit_encryption_mode",), ("preferred",), "TF-ELASTICACHE-CLEARTEXT-MIGRATION-MODE", "medium",
                  "The planned ElastiCache TLS migration mode still permits cleartext clients.",
                  "Switch to required mode once all clients use TLS.", ("transit_encryption_enabled", True)),
    ),
    "aws_lb": (
        Safeguard(("drop_invalid_header_fields",), (False,), "TF-ALB-INVALID-HEADERS-FORWARDED", "low",
                  "The Application Load Balancer is configured to forward invalid header names to targets.",
                  "Drop invalid header fields unless compatibility requires a reviewed exception.",
                  ("load_balancer_type", "application")),
        Safeguard(("desync_mitigation_mode",), ("monitor",), "TF-ALB-DESYNC-MONITOR-ONLY", "medium",
                  "The Application Load Balancer is configured to monitor malformed requests without mitigation.",
                  "Use defensive or strictest mode after testing legitimate clients.",
                  ("load_balancer_type", "application")),
        Safeguard(("access_logs", "enabled"), (False,), "TF-ALB-ACCESS-LOGGING-OFF", "low",
                  "Access logs are explicitly disabled on the planned Application Load Balancer.",
                  "Enable protected access logging or verify equivalent traffic visibility.",
                  ("load_balancer_type", "application")),
    ),
    "aws_cloudwatch_log_group": (
        Safeguard(("retention_in_days",), (0,), "TF-LOG-GROUP-RETENTION-UNBOUNDED", "low",
                  "The planned CloudWatch log group retains logs indefinitely.",
                  "Verify that indefinite retention is approved, or set a retention limit appropriate for the data."),
    ),
    "aws_secretsmanager_secret": (
        Safeguard(("recovery_window_in_days",), (0,), "TF-SECRET-IMMEDIATE-DELETION", "medium",
                  "The planned secret uses immediate deletion without a recovery window.",
                  "Use a recovery window for production secrets unless immediate removal is intentionally required."),
    ),
    "aws_cloudfront_distribution": (
        Safeguard(("default_cache_behavior", "viewer_protocol_policy"), ("allow-all",), "TF-CLOUDFRONT-VIEWER-HTTP", "medium",
                  "The default CloudFront cache behavior accepts plaintext viewer requests.",
                  "Require HTTPS or redirect viewers to HTTPS."),
    ),
    "aws_redshift_cluster": (
        Safeguard(("encrypted",), (False,), "TF-REDSHIFT-STORAGE-UNENCRYPTED", "high",
                  "The planned Redshift cluster disables storage encryption.",
                  "Enable encrypted Redshift storage and plan a supported migration if needed."),
        Safeguard(("publicly_accessible",), (True,), "TF-REDSHIFT-PUBLIC-ACCESS", "high",
                  "The planned Redshift cluster enables public accessibility.",
                  "Use private cluster connectivity and review security group rules."),
    ),
    "aws_msk_cluster": (
        Safeguard(("client_authentication", "unauthenticated"), (True,), "TF-MSK-UNAUTHENTICATED-CLIENTS", "high",
                  "The planned MSK cluster permits unauthenticated clients.",
                  "Require client authentication and review broker network access."),
        Safeguard(("encryption_info", "encryption_in_transit", "client_broker"), ("TLS_PLAINTEXT", "PLAINTEXT"),
                  "TF-MSK-CLEARTEXT-CLIENTS", "high",
                  "The planned MSK cluster permits unencrypted broker connections from clients.",
                  "Use TLS for all client-broker connections."),
    ),
    "aws_eks_cluster": (
        Safeguard(("enabled_cluster_log_types",), (False,), "TF-EKS-AUDIT-LOGGING-OFF", "medium",
                  "The planned EKS control plane log types omit the Kubernetes audit log.",
                  "Enable audit log delivery and restrict access to the log group.", required_member="audit"),
    ),
}
