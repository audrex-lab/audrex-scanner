"""Each rule from AUDX-TF-011 on: flags the bad setting, stays quiet on the good or unknowable one."""
import pytest

from audrex_scanner.scanner import scan

CLEAN_DB = "backup_retention_period = 7\ndeletion_protection = true"


def res(rtype, body, name="x"):
    return f'resource "{rtype}" "{name}" {{\n{body}\n}}\n'


CASES = [
    ("011", res("aws_db_instance", "deletion_protection = true"), res("aws_db_instance", CLEAN_DB)),
    ("011", res("aws_db_instance", "backup_retention_period = 0"), res("aws_db_instance", "backup_retention_period = var.days")),
    ("011", res("aws_rds_cluster", "backup_retention_period = 0"), res("aws_rds_cluster", "deletion_protection = true")),
    ("011", res("aws_db_instance", ""), res("aws_db_instance", "replicate_source_db = aws_db_instance.main.arn")),
    ("012", res("aws_db_instance", "deletion_protection = false"), res("aws_db_instance", "deletion_protection = var.protect")),
    ("012", res("aws_rds_cluster", ""), res("aws_db_instance", "cluster_identifier = aws_rds_cluster.x.id")),
    ("013", res("aws_db_instance", 'password = "not-a-real-one"'), res("aws_db_instance", "password = var.db_password")),
    ("013", res("aws_rds_cluster", 'master_password = "not-a-real-one"'), res("aws_rds_cluster", "manage_master_user_password = true")),
    ("014", res("aws_instance", 'ami = "ami-1"'), res("aws_instance", 'metadata_options {\nhttp_tokens = "required"\n}')),
    ("014", res("aws_launch_template", 'metadata_options {\nhttp_tokens = "optional"\n}'),
     res("aws_instance", 'launch_template {\nid = aws_launch_template.x.id\n}')),
    ("014", res("aws_instance", ""), res("aws_instance", 'dynamic "metadata_options" {\nfor_each = [1]\ncontent {\nhttp_tokens = "required"\n}\n}')),
    ("015", res("aws_efs_file_system", ""), res("aws_efs_file_system", "encrypted = true")),
    ("016", res("aws_eks_cluster", "vpc_config {\nsubnet_ids = []\n}"), res("aws_eks_cluster", "vpc_config {\nendpoint_public_access = false\n}")),
    ("016", res("aws_eks_cluster", 'vpc_config {\npublic_access_cidrs = ["0.0.0.0/0"]\n}'),
     res("aws_eks_cluster", 'vpc_config {\npublic_access_cidrs = ["203.0.113.0/24"]\n}')),
    ("017", res("aws_eks_cluster", 'enabled_cluster_log_types = ["api"]'), res("aws_eks_cluster", 'enabled_cluster_log_types = ["api", "audit"]')),
    ("017", res("aws_eks_cluster", ""), res("aws_eks_cluster", "enabled_cluster_log_types = var.log_types")),
    ("018", res("aws_ecr_repository", ""), res("aws_ecr_repository", "image_scanning_configuration {\nscan_on_push = true\n}")),
    ("018", res("aws_ecr_repository", "image_scanning_configuration {\nscan_on_push = false\n}"),
     res("aws_ecr_repository", "") + res("aws_ecr_registry_scanning_configuration", 'scan_type = "ENHANCED"')),
    ("019", res("aws_elasticache_replication_group", "at_rest_encryption_enabled = true"),
     res("aws_elasticache_replication_group", "at_rest_encryption_enabled = true\ntransit_encryption_enabled = true")),
    ("020", res("aws_cloudtrail", "is_multi_region_trail = true"),
     res("aws_cloudtrail", "is_multi_region_trail = true\nenable_log_file_validation = true")),
    ("021", res("aws_vpc", 'cidr_block = "10.0.0.0/16"'), res("aws_vpc", "") + res("aws_flow_log", "vpc_id = aws_vpc.x.id")),
    ("022", res("aws_cloudfront_distribution", 'default_cache_behavior {\nviewer_protocol_policy = "allow-all"\n}'),
     res("aws_cloudfront_distribution", 'default_cache_behavior {\nviewer_protocol_policy = "redirect-to-https"\n}')),
    ("023", res("aws_iam_access_key", "user = aws_iam_user.x.name"), res("aws_iam_role", 'name = "ci"')),
]


def flagged(tmp_path, tf):
    (tmp_path / "main.tf").write_text(tf)
    result = scan(str(tmp_path), repo_checks=False)
    assert not result.parse_errors
    return {f.rule.id for f in result.findings}


@pytest.mark.parametrize("rule, bad, good", CASES)
def test_rule(tmp_path, rule, bad, good):
    rule = f"AUDX-TF-{rule}"
    assert rule in flagged(tmp_path, bad)
    assert rule not in flagged(tmp_path, good)
