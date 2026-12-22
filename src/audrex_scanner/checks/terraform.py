"""Terraform checks for AWS resources.

Terraform is parsed with python-hcl2. Values are normalised so the checks work across
python-hcl2 versions, which differ in whether they keep quotes around strings and keys.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Tuple

import hcl2

from .. import fixes
from ..files import read_text
from ..models import Finding, Severity
from ..rules import get_rule

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
WORLD = {"0.0.0.0/0", "::/0"}
MODERN_TLS_POLICIES = re.compile(r"TLS13|TLS-1-2-2017|TLS-1-2-Ext|FS-1-2", re.I)


@dataclass
class Resource:
    type: str
    name: str
    body: Dict[str, Any]
    path: str
    line: Optional[int]

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"


# ── value helpers ─────────────────────────────────────────────────────────

def unquote(value: Any) -> Any:
    if isinstance(value, str) and len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def expr(value: Any) -> str:
    """Return a string form of a value with quotes and ${...} interpolation removed."""
    value = unquote(value)
    if isinstance(value, str):
        if value.startswith("${") and value.endswith("}"):
            return value[2:-1]
        return value
    return json.dumps(value)


def is_true(value: Any) -> bool:
    value = unquote(value)
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def blocks(body: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    return [b for b in as_list(body.get(name)) if isinstance(b, dict)]


def references(value: Any, rtype: str, rname: str) -> bool:
    """Does an expression reference rtype.rname (for example aws_s3_bucket.logs.id)?"""
    text = expr(value) if not isinstance(value, (dict, list)) else json.dumps(value)
    return re.search(rf"\b{re.escape(rtype)}\.{re.escape(rname)}\b", text) is not None


# ── parsing ───────────────────────────────────────────────────────────────

def parse_resources(root: Path, rel_paths: Iterable[str]) -> Tuple[List[Resource], List[str], List[str]]:
    """Parse .tf files. Returns (resources, data_sources_as_resources, parse_errors)."""
    resources: List[Resource] = []
    data_sources: List[Resource] = []
    errors: List[str] = []
    for rel in rel_paths:
        if PurePosixPath(rel).suffix != ".tf":
            continue
        text = read_text(root / rel)
        if text is None:
            continue
        try:
            doc = hcl2.loads(text)
        except Exception as exc:  # python-hcl2 raises several exception types
            errors.append(f"{rel}: {exc.__class__.__name__}")
            continue
        for kind, target in (("resource", resources), ("data", data_sources)):
            for entry in as_list(doc.get(kind)):
                if not isinstance(entry, dict):
                    continue
                for rtype, named in entry.items():
                    rtype = unquote(rtype)
                    if not isinstance(named, dict):
                        continue
                    for rname, body in named.items():
                        rname = unquote(rname)
                        line = _find_line(text, kind, rtype, rname)
                        target.append(Resource(rtype, rname, body if isinstance(body, dict) else {}, rel, line))
    return resources, data_sources, errors


def _find_line(text: str, kind: str, rtype: str, rname: str) -> Optional[int]:
    m = re.search(rf'^[ \t]*{kind}[ \t]+"{re.escape(rtype)}"[ \t]+"{re.escape(rname)}"', text, re.M)
    return text.count("\n", 0, m.start()) + 1 if m else None


# ── checks ────────────────────────────────────────────────────────────────

def run(root: Path, rel_paths: List[str]) -> Tuple[List[Finding], List[str]]:
    resources, data_sources, errors = parse_resources(root, rel_paths)
    by_type: Dict[str, List[Resource]] = {}
    for r in resources:
        by_type.setdefault(r.type, []).append(r)

    findings: List[Finding] = []
    findings += _s3(by_type)
    findings += _security_groups(by_type)
    findings += _ebs(by_type)
    findings += _rds(by_type)
    findings += _kms(by_type)
    findings += _iam(by_type, data_sources)
    findings += _cloudtrail(resources, by_type)
    findings += _listeners(by_type)
    findings += _rds_resilience(by_type)
    findings += _imds(by_type)
    findings += _storage_and_cache_encryption(by_type)
    findings += _eks(by_type)
    findings += _ecr(by_type)
    findings += _trail_quality(by_type)
    findings += _flow_logs(by_type)
    findings += _cloudfront(by_type)
    findings += _access_keys(by_type)
    return findings, errors


def _s3(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    sse = by_type.get("aws_s3_bucket_server_side_encryption_configuration", [])
    pab = by_type.get("aws_s3_bucket_public_access_block", [])
    acls = by_type.get("aws_s3_bucket_acl", [])
    for b in by_type.get("aws_s3_bucket", []):
        has_inline_sse = bool(blocks(b.body, "server_side_encryption_configuration"))
        has_sse = has_inline_sse or any(references(s.body.get("bucket"), b.type, b.name) for s in sse)
        if not has_sse:
            out.append(Finding(
                get_rule("AUDX-TF-001"), b.path, f"{b.address} has no server-side encryption configuration.",
                line=b.line, resource=b.address, fix=fixes.s3_encryption(b.path, b.name),
            ))
        if not any(references(p.body.get("bucket"), b.type, b.name) for p in pab):
            out.append(Finding(
                get_rule("AUDX-TF-002"), b.path, f"{b.address} has no public access block.",
                line=b.line, resource=b.address, fix=fixes.s3_public_access_block(b.path, b.name),
            ))
        public_acl = expr(b.body.get("acl", "")) in ("public-read", "public-read-write")
        public_acl = public_acl or any(
            references(a.body.get("bucket"), b.type, b.name)
            and expr(a.body.get("acl", "")) in ("public-read", "public-read-write")
            for a in acls
        )
        if public_acl:
            out.append(Finding(
                get_rule("AUDX-TF-002"), b.path, f"{b.address} uses a public ACL.",
                line=b.line, resource=b.address, severity=Severity.CRITICAL,
            ))
    return out


def _ingress_rules(r: Resource) -> List[Tuple[Any, Any, List[str]]]:
    """(from_port, to_port, cidrs) for each ingress rule a resource defines."""
    rules: List[Tuple[Any, Any, List[str]]] = []
    if r.type == "aws_security_group":
        for ing in blocks(r.body, "ingress"):
            cidrs = [expr(c) for c in as_list(ing.get("cidr_blocks")) + as_list(ing.get("ipv6_cidr_blocks"))]
            rules.append((ing.get("from_port"), ing.get("to_port"), cidrs))
    elif r.type == "aws_security_group_rule" and expr(r.body.get("type", "")) == "ingress":
        cidrs = [expr(c) for c in as_list(r.body.get("cidr_blocks")) + as_list(r.body.get("ipv6_cidr_blocks"))]
        rules.append((r.body.get("from_port"), r.body.get("to_port"), cidrs))
    elif r.type == "aws_vpc_security_group_ingress_rule":
        cidrs = [expr(r.body.get(k)) for k in ("cidr_ipv4", "cidr_ipv6") if r.body.get(k) is not None]
        rules.append((r.body.get("from_port"), r.body.get("to_port"), cidrs))
    return rules


def _port(value: Any) -> Optional[int]:
    try:
        return int(expr(value))
    except (TypeError, ValueError):
        return None


def _security_groups(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for rtype in ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        for r in by_type.get(rtype, []):
            for from_port, to_port, cidrs in _ingress_rules(r):
                if not WORLD.intersection(cidrs):
                    continue
                lo, hi = _port(from_port), _port(to_port)
                if lo is None and hi is None and rtype == "aws_vpc_security_group_ingress_rule":
                    lo, hi = 0, 65535  # ip_protocol = "-1" rules have no ports
                if lo is None or hi is None:
                    continue
                if lo <= 0 and hi in (0, 65535, -1):
                    exposed, severity = "all ports", Severity.CRITICAL
                else:
                    ports = f"port {lo}" if lo == hi else f"ports {lo}-{hi}"
                    admin = [name for port, name in ADMIN_PORTS.items() if lo <= port <= hi]
                    if admin:
                        exposed, severity = " and ".join(admin) + f" ({ports})", Severity.CRITICAL
                    elif {lo, hi} <= {80, 443}:
                        continue  # public web traffic is expected
                    else:
                        exposed, severity = ports, Severity.MEDIUM
                out.append(Finding(
                    get_rule("AUDX-TF-003"), r.path, f"{r.address} allows {exposed} from the internet.",
                    line=r.line, resource=r.address, severity=severity,
                ))
    return out


def _ebs(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for v in by_type.get("aws_ebs_volume", []):
        if not is_true(v.body.get("encrypted")):
            out.append(Finding(
                get_rule("AUDX-TF-004"), v.path, f"{v.address} is not encrypted.",
                line=v.line, resource=v.address, fix=fixes.ebs_encryption_by_default(v.path),
            ))
    for inst in by_type.get("aws_instance", []):
        for dev in ("root_block_device", "ebs_block_device"):
            for blk in blocks(inst.body, dev):
                if not is_true(blk.get("encrypted")):
                    out.append(Finding(
                        get_rule("AUDX-TF-004"), inst.path, f"{inst.address} {dev} is not encrypted.",
                        line=inst.line, resource=inst.address, fix=fixes.ebs_encryption_by_default(inst.path),
                    ))
    return out


def _rds(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for rtype in ("aws_db_instance", "aws_rds_cluster"):
        for db in by_type.get(rtype, []):
            # Aurora instances inherit encryption from their cluster
            aurora_member = rtype == "aws_db_instance" and db.body.get("cluster_identifier") is not None
            if not aurora_member and not is_true(db.body.get("storage_encrypted")):
                out.append(Finding(
                    get_rule("AUDX-TF-005"), db.path, f"{db.address} has storage_encrypted unset or false.",
                    line=db.line, resource=db.address,
                ))
            if is_true(db.body.get("publicly_accessible")):
                out.append(Finding(
                    get_rule("AUDX-TF-006"), db.path, f"{db.address} is publicly accessible.",
                    line=db.line, resource=db.address,
                ))
    return out


def _kms(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for key in by_type.get("aws_kms_key", []):
        spec = expr(key.body.get("customer_master_key_spec", "SYMMETRIC_DEFAULT"))
        if spec != "SYMMETRIC_DEFAULT":
            continue  # rotation is only supported for symmetric keys
        if not is_true(key.body.get("enable_key_rotation")):
            out.append(Finding(
                get_rule("AUDX-TF-007"), key.path, f"{key.address} does not enable key rotation.",
                line=key.line, resource=key.address,
            ))
    return out


_POLICY_TYPES = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")


def _statement_is_admin(stmt: Dict[str, Any]) -> bool:
    if str(stmt.get("Effect", "Allow")) != "Allow":
        return False
    actions = as_list(stmt.get("Action"))
    resources = as_list(stmt.get("Resource"))
    return "*" in actions and "*" in resources


def _policy_is_admin(raw: Any) -> bool:
    text = expr(raw)
    if not isinstance(text, str):
        return False
    heredoc = re.match(r"^<<-?(\w+)\s*\n(.*)\n\s*\1\s*$", text, re.S)
    if heredoc:
        text = heredoc.group(2)
    try:  # literal JSON
        doc = json.loads(text)
        return any(_statement_is_admin(s) for s in as_list(doc.get("Statement")) if isinstance(s, dict))
    except (ValueError, AttributeError):
        pass
    # jsonencode({...}) expression or JSON we could not parse: look for a statement with both wildcards
    for stmt in re.findall(r"\{[^{}]*\}", text):
        if (re.search(r'Action"?\s*[=:]\s*\[?\s*"\*"', stmt)
                and re.search(r'Resource"?\s*[=:]\s*\[?\s*"\*"', stmt)
                and not re.search(r'Effect"?\s*[=:]\s*"Deny"', stmt)):
            return True
    return False


def _iam(by_type: Dict[str, List[Resource]], data_sources: List[Resource]) -> List[Finding]:
    out: List[Finding] = []
    for rtype in _POLICY_TYPES:
        for p in by_type.get(rtype, []):
            if _policy_is_admin(p.body.get("policy")):
                out.append(Finding(
                    get_rule("AUDX-TF-008"), p.path, f"{p.address} allows every action on every resource.",
                    line=p.line, resource=p.address,
                ))
    for d in data_sources:
        if d.type != "aws_iam_policy_document":
            continue
        for stmt in blocks(d.body, "statement"):
            if expr(stmt.get("effect", "Allow")) == "Deny":
                continue
            actions = [expr(a) for a in as_list(stmt.get("actions"))]
            resources = [expr(a) for a in as_list(stmt.get("resources"))]
            if "*" in actions and "*" in resources:
                out.append(Finding(
                    get_rule("AUDX-TF-008"), d.path, f"data.{d.address} allows every action on every resource.",
                    line=d.line, resource=f"data.{d.address}",
                ))
    return out


def _cloudtrail(resources: List[Resource], by_type: Dict[str, List[Resource]]) -> List[Finding]:
    aws = [r for r in resources if r.type.startswith("aws_")]
    if not aws or by_type.get("aws_cloudtrail"):
        return []
    first = sorted(aws, key=lambda r: (r.path, r.line or 0))[0]
    directory = str(PurePosixPath(first.path).parent)
    return [Finding(
        get_rule("AUDX-TF-009"), first.path, "AWS resources are defined but no aws_cloudtrail exists in this scan.",
        line=None, resource=None, fix=fixes.cloudtrail(directory),
    )]


def _listeners(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for rtype in ("aws_lb_listener", "aws_alb_listener"):
        for lst in by_type.get(rtype, []):
            protocol = expr(lst.body.get("protocol", "")).upper()
            if protocol == "HTTP":
                actions = blocks(lst.body, "default_action")
                if not any(expr(a.get("type", "")) == "redirect" for a in actions):
                    out.append(Finding(
                        get_rule("AUDX-TF-010"), lst.path, f"{lst.address} serves HTTP without redirecting to HTTPS.",
                        line=lst.line, resource=lst.address,
                    ))
            elif protocol == "HTTPS":
                policy = expr(lst.body.get("ssl_policy", ""))
                # An unset policy is not flagged: the AWS default for new listeners is TLS 1.3/1.2.
                if policy and not policy.startswith("var.") and not MODERN_TLS_POLICIES.search(policy):
                    out.append(Finding(
                        get_rule("AUDX-TF-010"), lst.path,
                        f"{lst.address} uses SSL policy {policy}, which allows TLS versions older than 1.2.",
                        line=lst.line, resource=lst.address,
                    ))
    return out


def _finding(rule_id: str, r: Resource, message: str) -> Finding:
    return Finding(get_rule(rule_id), r.path, f"{r.address} {message}", line=r.line, resource=r.address)


def _is_dynamic(value: Any) -> bool:
    """True for references and expressions whose value a static scan cannot know."""
    value = unquote(value)
    return isinstance(value, str) and "${" in value


def _is_off(value: Any) -> bool:
    """Unset or explicitly not true. Dynamic values get the benefit of the doubt."""
    return not is_true(value) and not _is_dynamic(value)


def _has_dynamic_block(body: Dict[str, Any], name: str) -> bool:
    return any(unquote(k) == name for d in blocks(body, "dynamic") for k in d)


def _rds_resilience(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for rtype in ("aws_db_instance", "aws_rds_cluster"):
        for db in by_type.get(rtype, []):
            b = db.body
            password = b.get("password", b.get("master_password"))
            if isinstance(password, str) and unquote(password) and not _is_dynamic(password):
                out.append(_finding("AUDX-TF-013", db, "has its master password written in the code."))
            # Aurora members and read replicas take these settings from their cluster or source.
            if b.get("cluster_identifier") is not None and rtype == "aws_db_instance":
                continue
            if b.get("replicate_source_db") is not None or b.get("replication_source_identifier") is not None:
                continue
            # aws_rds_cluster defaults to one day of backups, aws_db_instance to none.
            retention = b.get("backup_retention_period")
            if (retention is None and rtype == "aws_db_instance") or _port(retention) == 0:
                out.append(_finding("AUDX-TF-011", db, "has no automated backups (backup_retention_period unset or 0)."))
            if _is_off(b.get("deletion_protection")):
                out.append(_finding("AUDX-TF-012", db, "has deletion_protection unset or false."))
    return out


def _imds(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for rtype in ("aws_instance", "aws_launch_template"):
        for r in by_type.get(rtype, []):
            if rtype == "aws_instance" and r.body.get("launch_template") is not None:
                continue  # the launch template decides
            if _has_dynamic_block(r.body, "metadata_options"):
                continue
            opts = blocks(r.body, "metadata_options")
            if any(expr(o.get("http_tokens", "")) == "required" or _is_dynamic(o.get("http_tokens"))
                   or expr(o.get("http_endpoint", "")) == "disabled" for o in opts):
                continue
            out.append(_finding("AUDX-TF-014", r, "does not set http_tokens = \"required\"."))
    return out


def _storage_and_cache_encryption(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out = [_finding("AUDX-TF-015", r, "is not encrypted.")
           for r in by_type.get("aws_efs_file_system", []) if _is_off(r.body.get("encrypted"))]
    for r in by_type.get("aws_elasticache_replication_group", []):
        if r.body.get("global_replication_group_id") is not None:
            continue  # inherited from the primary group
        missing = [label for key, label in (("at_rest_encryption_enabled", "at rest"),
                                            ("transit_encryption_enabled", "in transit")) if _is_off(r.body.get(key))]
        if missing:
            out.append(_finding("AUDX-TF-019", r, f"has no encryption {' or '.join(missing)}."))
    return out


def _eks(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for r in by_type.get("aws_eks_cluster", []):
        for vpc in blocks(r.body, "vpc_config"):
            public = vpc.get("endpoint_public_access")
            if public is not None and not is_true(public):
                continue  # private, or decided by a variable
            cidrs = vpc.get("public_access_cidrs")
            if cidrs is None or WORLD.intersection(expr(c) for c in as_list(cidrs)):
                out.append(_finding("AUDX-TF-016", r, "has a public API endpoint reachable from any address."))
        logs = r.body.get("enabled_cluster_log_types")
        if not _is_dynamic(logs) and "audit" not in [expr(x) for x in as_list(logs)]:
            if not any(_is_dynamic(x) for x in as_list(logs)):
                out.append(_finding("AUDX-TF-017", r, "does not send audit logs."))
    return out


def _ecr(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    if by_type.get("aws_ecr_registry_scanning_configuration"):
        return []
    out: List[Finding] = []
    for r in by_type.get("aws_ecr_repository", []):
        if _has_dynamic_block(r.body, "image_scanning_configuration"):
            continue
        if all(_is_off(c.get("scan_on_push")) for c in blocks(r.body, "image_scanning_configuration")):
            out.append(_finding("AUDX-TF-018", r, "does not scan images on push."))
    return out


def _trail_quality(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for r in by_type.get("aws_cloudtrail", []):
        missing = [k for k in ("is_multi_region_trail", "enable_log_file_validation") if _is_off(r.body.get(k))]
        if missing:
            out.append(_finding("AUDX-TF-020", r, f"does not enable {' and '.join(missing)}."))
    return out


def _flow_logs(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    logs = by_type.get("aws_flow_log", [])
    return [_finding("AUDX-TF-021", v, "has no flow log in this scan.") for v in by_type.get("aws_vpc", [])
            if not any(references(log.body.get("vpc_id"), v.type, v.name) for log in logs)]


def _cloudfront(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    out: List[Finding] = []
    for r in by_type.get("aws_cloudfront_distribution", []):
        behaviours = blocks(r.body, "default_cache_behavior") + blocks(r.body, "ordered_cache_behavior")
        if any(expr(b.get("viewer_protocol_policy", "")) == "allow-all" for b in behaviours):
            out.append(_finding("AUDX-TF-022", r, "accepts plain HTTP from viewers."))
    return out


def _access_keys(by_type: Dict[str, List[Resource]]) -> List[Finding]:
    return [_finding("AUDX-TF-023", r, "creates a permanent access key.") for r in by_type.get("aws_iam_access_key", [])]
