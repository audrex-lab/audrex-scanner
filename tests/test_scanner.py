import json
import shutil
from collections import Counter
from pathlib import Path

import pytest

from audrex_scanner import catalogue
from audrex_scanner.cli import main
from audrex_scanner.models import Severity
from audrex_scanner.report import sarif
from audrex_scanner.rules import all_rules
from audrex_scanner.scanner import scan, write_fixes

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def insecure(tmp_path):
    dest = tmp_path / "insecure"
    shutil.copytree(FIXTURES / "insecure", dest)
    return dest


@pytest.fixture
def secure(tmp_path):
    dest = tmp_path / "secure"
    shutil.copytree(FIXTURES / "secure", dest)
    return dest


def rule_counts(result):
    return Counter(f.rule.id for f in result.findings)


# ── catalogue ─────────────────────────────────────────────────────────────

def test_catalogue_is_complete():
    assert len(catalogue.nis2_measures()) == 10
    controls = catalogue.iso_controls()
    assert len(controls) == 93
    assert Counter(c["theme"] for c in controls) == {"5": 37, "6": 8, "7": 14, "8": 34}
    assert len({c["id"] for c in controls}) == 93


def test_mapping_references_exist():
    iso = catalogue.iso_by_id()
    nis2 = catalogue.nis2_by_id()
    mapped = set()
    for m in catalogue.nis2_to_iso():
        assert m["nis2"] in nis2
        mapped.add(m["nis2"])
        for c in m["controls"]:
            assert c in iso, c
    assert mapped == set(nis2)


def test_every_rule_maps_to_known_controls():
    iso = catalogue.iso_by_id()
    nis2 = catalogue.nis2_by_id()
    for r in all_rules():
        assert r.nis2 and r.iso27001, r.id
        assert all(m in nis2 for m in r.nis2), r.id
        assert all(c in iso for c in r.iso27001), r.id


# ── terraform ─────────────────────────────────────────────────────────────

def test_insecure_terraform_is_flagged(insecure):
    counts = rule_counts(scan(str(insecure)))
    assert counts["AUDX-TF-001"] == 2  # both buckets lack encryption config
    assert counts["AUDX-TF-002"] == 3  # 2 missing blocks + 1 public ACL
    assert counts["AUDX-TF-003"] == 2  # SSH from 0.0.0.0/0 and all-ports rule; 443 is fine
    assert counts["AUDX-TF-004"] == 1
    assert counts["AUDX-TF-005"] == 1
    assert counts["AUDX-TF-006"] == 1
    assert counts["AUDX-TF-007"] == 1
    assert counts["AUDX-TF-008"] == 2  # jsonencode policy and policy document
    assert counts["AUDX-TF-009"] == 1
    assert counts["AUDX-TF-010"] == 2  # plain HTTP and outdated TLS policy


def test_secure_terraform_is_clean(secure):
    result = scan(str(secure))
    assert [f for f in result.findings if f.rule.category == "terraform"] == []


def test_severity_overrides(insecure):
    result = scan(str(insecure))
    public_acl = [f for f in result.findings if "public ACL" in f.message]
    assert public_acl and public_acl[0].effective_severity == Severity.CRITICAL
    ssh = [f for f in result.findings if f.rule.id == "AUDX-TF-003" and "SSH" in f.message]
    assert ssh and ssh[0].effective_severity == Severity.CRITICAL


def test_line_numbers(insecure):
    result = scan(str(insecure))
    db = next(f for f in result.findings if f.rule.id == "AUDX-TF-006")
    text = (insecure / "infra/main.tf").read_text().splitlines()
    assert 'resource "aws_db_instance" "main"' in text[db.line - 1]


# ── repository ────────────────────────────────────────────────────────────

def test_repo_checks(insecure, secure):
    bad = rule_counts(scan(str(insecure)))
    for rid in ("AUDX-REPO-001", "AUDX-REPO-002", "AUDX-REPO-003", "AUDX-REPO-004", "AUDX-REPO-005", "AUDX-REPO-006"):
        assert bad[rid] == 1, rid
    good = rule_counts(scan(str(secure)))
    assert not [r for r in good if r.startswith("AUDX-REPO")]


def test_dependabot_fix_detects_ecosystems(insecure):
    result = scan(str(insecure))
    fix = next(f.fix for f in result.findings if f.rule.id == "AUDX-REPO-001")
    assert '"pip"' in fix.content and '"terraform"' in fix.content and '"github-actions"' in fix.content


# ── secrets ───────────────────────────────────────────────────────────────

def test_secrets_are_found_and_masked(tmp_path):
    # Built at runtime so this repository never contains a credential-shaped string.
    fake_key = "AKIA" + "Z7QH3MNB2XK9WPTD"
    fake_token = "ghp_" + "a1B2" * 9
    (tmp_path / "config.py").write_text(f'KEY = "{fake_key}"\nTOKEN = "{fake_token}"\nOK = "{fake_key}"  # audrex:ignore\n')
    (tmp_path / "docs.md").write_text("AKIAIOSFODNN7EXAMPLE is the AWS documentation example\n")
    result = scan(str(tmp_path), repo_checks=False)
    found = [f for f in result.findings if f.rule.id == "AUDX-SEC-001"]
    assert len(found) == 2
    for f in found:
        assert fake_key not in f.message and fake_token not in f.message


def test_env_file_only_flagged_when_tracked(tmp_path):
    (tmp_path / ".env").write_text("X=1\n")
    result = scan(str(tmp_path), repo_checks=False)
    assert not [f for f in result.findings if f.rule.id == "AUDX-SEC-002"]


# ── fixes and reports ─────────────────────────────────────────────────────

def test_write_fixes_never_overwrites(insecure, tmp_path):
    result = scan(str(insecure))
    out = tmp_path / "fixes"
    written = write_fixes(result, str(out))
    assert written and all(status == "written" for _, status in written)
    assert (out / "infra/audrex_fix_customer_data_encryption.tf").exists()
    again = write_fixes(result, str(out))
    assert all(status == "exists" for _, status in again)


def test_generated_terraform_parses(insecure, tmp_path):
    import hcl2

    result = scan(str(insecure))
    for f in result.findings:
        if f.fix and f.fix.path.endswith(".tf"):
            hcl2.loads(f.fix.content)


def test_sarif_is_valid_shape(insecure):
    result = scan(str(insecure))
    doc = json.loads(sarif(result, result.findings))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(res["ruleId"] in rule_ids for res in run["results"])
    assert len(run["results"]) == len(result.findings)


def test_cli_exit_codes(insecure, secure, capsys):
    assert main(["scan", str(insecure), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["critical"] >= 1
    assert main(["scan", str(insecure), "--fail-on", "none", "--format", "markdown"]) == 0
    assert main(["scan", str(secure)]) == 0
    assert main(["explain", "21(2)(h)"]) == 0
    assert main(["explain", "A.8.24"]) == 0
    assert main(["explain", "AUDX-TF-003"]) == 0
    assert main(["explain", "nope"]) == 2


def test_documentation_placeholders_are_ignored(tmp_path):
    (tmp_path / "docs.md").write_text(
        'SLACK_BOT_TOKEN=xoxb-xxxxxxxxxxxx\n'
        '"private_key": "-----BEGIN RSA PRIVATE KEY-----..."\n'
        'token: ghp_' + 'x' * 36 + '\n'
    )
    pem = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjEAAAAA" + "B" * 40 + "\n-----END OPENSSH PRIVATE KEY-----\n"
    (tmp_path / "id_key").write_text(pem)
    result = scan(str(tmp_path), repo_checks=False)
    found = [f for f in result.findings if f.rule.id == "AUDX-SEC-001"]
    assert [f.path for f in found] == ["id_key"]


# ── hosted (remote) mode ──────────────────────────────────────────────────

def test_parse_repo_accepts_names_and_urls():
    from audrex_scanner.github_fetch import FetchError, parse_repo

    assert parse_repo("hashicorp/terraform") == "hashicorp/terraform"
    assert parse_repo("https://github.com/hashicorp/terraform.git") == "hashicorp/terraform"
    assert parse_repo("github.com/hashicorp/terraform/tree/main/docs") == "hashicorp/terraform"
    for bad in ["../etc/passwd", "hashicorp", "https://evil.example/a/b", "a/b; rm -rf /", ""]:
        with pytest.raises(FetchError):
            parse_repo(bad)


def test_safe_extract_blocks_traversal_and_links(tmp_path):
    import io
    import tarfile

    from audrex_scanner.github_fetch import _safe_extract

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        def add(name, data=b"x", kind=tarfile.REGTYPE, link=""):
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = link
            info.size = len(data) if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
        add("repo-abc/", kind=tarfile.DIRTYPE)
        add("repo-abc/main.tf", b'resource "aws_s3_bucket" "a" {}\n')
        add("repo-abc/../../escape.txt")
        add("repo-abc/link", kind=tarfile.SYMTYPE, link="/etc/passwd")
    root = _safe_extract(buf.getvalue(), tmp_path)
    assert (root / "main.tf").exists()
    assert not (root / "link").exists()
    assert not (tmp_path.parent / "escape.txt").exists()
