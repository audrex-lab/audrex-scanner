# audrex-scanner

**Open-source NIS2 and ISO 27001 checks for Terraform and GitHub repositories, with the fix included.**

`audrex-scanner` reads your infrastructure code and repository settings, finds the misconfigurations
auditors ask about, and tells you exactly which **NIS2 Art. 21(2)** measure and **ISO/IEC 27001:2022
Annex A** control each finding affects. For common problems it writes the Terraform or config file
that fixes it.

```text
$ audrex-scanner scan .
CRITICAL AUDX-TF-006  RDS database is publicly accessible
         infra/main.tf:39  aws_db_instance.main is publicly accessible.
         NIS2 Art. 21(2)(i), Art. 21(2)(e) · ISO 27001 A.8.3, A.8.20, A.8.22

HIGH     AUDX-TF-002  S3 bucket has no public access block
         infra/main.tf:1  aws_s3_bucket.customer_data has no public access block.
         NIS2 Art. 21(2)(i) · ISO 27001 A.5.15, A.8.3
         fix: Block public access for aws_s3_bucket.customer_data → infra/audrex_fix_customer_data_public_access_block.tf
...
Findings: 4 critical, 7 high, 6 medium, 5 low
```

- **Local and private.** No account, no network calls, no telemetry. Your code never leaves your machine.
- **Mapped, not just flagged.** Every rule cites the NIS2 measure and Annex A control it supports, so
  the output is usable as audit evidence.
- **Fixes as files, never edits.** Suggested fixes are new files you review and commit. Existing files
  are never overwritten.
- **CI-ready.** Exit codes, JSON, Markdown, and SARIF for GitHub code scanning.
- **AI-ready.** An MCP server lets Claude, Cursor and other assistants scan and explain findings.

## Install

```bash
pipx install git+https://github.com/audrex-lab/audrex-scanner
```

Or with pip in a virtual environment: `pip install git+https://github.com/audrex-lab/audrex-scanner`.
Python 3.9 or newer.

## Use

```bash
audrex-scanner scan .                          # human-readable report, exit 1 on high or critical
audrex-scanner scan infra/ --fail-on critical  # only fail the build on critical findings
audrex-scanner scan . --format sarif -o audrex.sarif
audrex-scanner scan . --format markdown        # paste into a PR or audit ticket
audrex-scanner scan . --write-fixes audrex-fixes/   # write suggested fix files for review
audrex-scanner scan . --apply-fixes            # create fix files next to the code (never overwrites)

audrex-scanner rules                    # every rule with its mapping
audrex-scanner controls nis2            # NIS2 Art. 21(2)(a)–(j) → ISO 27001 controls
audrex-scanner controls iso27001        # all 93 Annex A controls → NIS2 measures
audrex-scanner explain "21(2)(h)"       # which controls and rules cover a NIS2 measure
audrex-scanner explain A.8.24
audrex-scanner explain AUDX-TF-003
```

Inside a git repository only **tracked** files are scanned, which is what you actually ship.
Use `--all-files` to include untracked files. Suppress a single line with an `audrex:ignore` comment,
or a whole rule with `--ignore-rule AUDX-TF-009`.

## Rules

| Rule | Severity | Check | NIS2 Art. 21(2) | ISO 27001:2022 |
|---|---|---|---|---|
| AUDX-TF-001 | medium | S3 bucket has no declared server-side encryption | (h) | A.8.24 |
| AUDX-TF-002 | high | S3 bucket has no public access block (critical if public ACL) | (i) | A.5.15, A.8.3 |
| AUDX-TF-003 | high | Security group open to the internet (critical for SSH, RDP, all ports) | (e), (i) | A.8.20, A.8.22 |
| AUDX-TF-004 | high | EBS volume not encrypted | (h) | A.8.24 |
| AUDX-TF-005 | high | RDS storage not encrypted | (h) | A.8.24 |
| AUDX-TF-006 | critical | RDS database publicly accessible | (i), (e) | A.8.3, A.8.20, A.8.22 |
| AUDX-TF-007 | medium | KMS key rotation disabled | (h) | A.8.24 |
| AUDX-TF-008 | high | IAM policy allows `*` on `*` | (i) | A.5.15, A.5.18, A.8.2 |
| AUDX-TF-009 | low | No CloudTrail trail defined | (b) | A.8.15, A.8.16 |
| AUDX-TF-010 | medium | Load balancer allows HTTP or TLS older than 1.2 | (h) | A.8.24, A.5.14 |
| AUDX-TF-011 | medium | RDS automated backups are not configured | (c) | A.8.13 |
| AUDX-TF-012 | low | RDS deletion protection is off | (c) | A.8.13, A.8.14 |
| AUDX-TF-013 | high | Database password is written in Terraform | (h), (i) | A.5.17 |
| AUDX-TF-014 | medium | EC2 instance does not require IMDSv2 | (e), (i) | A.8.9 |
| AUDX-TF-015 | high | EFS file system is not encrypted | (h) | A.8.24 |
| AUDX-TF-016 | high | EKS API endpoint is open to the internet | (e), (i) | A.8.20, A.8.22 |
| AUDX-TF-017 | medium | EKS audit logging is off | (b) | A.8.15, A.8.16 |
| AUDX-TF-018 | medium | ECR images are not scanned on push | (e) | A.8.8 |
| AUDX-TF-019 | high | ElastiCache replication group is not encrypted | (h) | A.8.24 |
| AUDX-TF-020 | medium | CloudTrail misses regions or log validation | (b) | A.8.15 |
| AUDX-TF-021 | low | VPC has no flow logs | (b) | A.8.15, A.8.16 |
| AUDX-TF-022 | medium | CloudFront accepts unencrypted HTTP | (h) | A.8.24, A.5.14 |
| AUDX-TF-023 | medium | Long-lived IAM access key is created | (i) | A.5.17, A.8.2 |
| AUDX-REPO-001 | medium | No Dependabot or Renovate | (e), (g) | A.8.8 |
| AUDX-REPO-002 | low | No SECURITY.md (vulnerability disclosure) | (e) | A.8.8, A.5.24 |
| AUDX-REPO-003 | low | No CODEOWNERS | (e), (i) | A.8.4, A.8.32 |
| AUDX-REPO-004 | low | Third-party GitHub Action not pinned to a commit | (d) | A.5.21, A.8.30 |
| AUDX-REPO-005 | high | `pull_request_target` workflow checks out untrusted code | (e), (d) | A.8.25, A.8.31 |
| AUDX-REPO-006 | low | Workflow token permissions not restricted | (i) | A.8.2 |
| AUDX-SEC-001 | critical | Credential committed (AWS, GitHub, Slack, Stripe, Google, OpenAI, Anthropic, private keys) | (h), (i) | A.5.17, A.8.12 |
| AUDX-SEC-002 | high | `.env` file tracked in git | (i) | A.5.17 |

Terraform support currently covers AWS. Azure and GCP rules are on the roadmap; contributions welcome.

## GitHub Action

```yaml
name: compliance
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only needed for the SARIF upload
jobs:
  audrex:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: audrex-lab/audrex-scanner@v0.1.0   # pin to a commit SHA in production
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: audrex-scanner.sarif
```

## MCP server (Claude, Cursor, other assistants)

```bash
pipx install "audrex-scanner[mcp] @ git+https://github.com/audrex-lab/audrex-scanner"   # Python 3.10+
```

Add it to your assistant's MCP configuration, for example Claude Desktop:

```json
{
  "mcpServers": {
    "audrex-scanner": { "command": "audrex-scanner-mcp" }
  }
}
```

Tools: `scan_directory`, `list_rules`, `explain_rule`, `list_nis2_measures`, `get_iso_control`,
`suggest_fix`. Everything runs locally and secret values are masked in results.

## The catalogue

[`src/audrex_scanner/catalogue/`](src/audrex_scanner/catalogue/) holds plain YAML you can reuse in
your own tools:

- `nis2_art21.yaml`: the ten NIS2 Art. 21(2) measures, (a) to (j)
- `iso27001_2022_annex_a.yaml`: all 93 Annex A control identifiers with short titles
- `nis2_to_iso27001.yaml`: an indicative mapping between the two

The mapping is an engineering aid, **not legal advice and not an official correspondence table**.
ISO 27001 certification alone does not prove NIS2 compliance: NIS2 adds obligations such as
management accountability (Art. 20) and incident reporting deadlines (Art. 23). If you spot a
mapping you disagree with, please open an issue with your reasoning.

## What it does not do

Static checks cannot prove compliance. They cover the technical, code-visible part of NIS2 and
ISO 27001: no scanner can check your risk assessment, supplier contracts, training records or
incident-response exercises. Use `audrex-scanner` to find and fix the technical gaps quickly, and
your ISMS or auditor for the rest.

## Audrex platform

The hosted [Audrex](https://audrex.ai) platform builds on this scanner for teams that need more:
continuous scanning of a whole GitHub organisation, fix pull requests opened automatically,
an evidence trail and auditor exports, and dashboards for management. The scanner stays free and
open source.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). NIS2 text is from Directive (EU) 2022/2555. ISO/IEC 27001 is a standard of
ISO and IEC; this project is not affiliated with them. See [NOTICE](NOTICE).
