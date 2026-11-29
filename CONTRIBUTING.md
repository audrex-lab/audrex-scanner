# Contributing

Thanks for helping. The most valuable contributions are:

1. **New rules**, especially Azure and GCP Terraform checks.
2. **Mapping corrections** in `src/audrex_scanner/catalogue/nis2_to_iso27001.yaml`, with your reasoning.
3. **False positives or missed findings**: open an issue with a minimal Terraform or workflow snippet.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Adding a rule

1. Add the rule to `src/audrex_scanner/rules.py` with its NIS2 measure and ISO 27001 controls.
   `tests/test_scanner.py` fails if a rule maps to an unknown control.
2. Implement the check in `src/audrex_scanner/checks/`.
3. Add an insecure example to `tests/fixtures/insecure/` and make sure `tests/fixtures/secure/` stays clean.
4. If the fix is mechanical, add a generator to `src/audrex_scanner/fixes.py`. Fixes must be new
   files and must parse.
5. Add the rule to the table in `README.md`.

Never commit real credentials, even revoked ones. Tests build credential-shaped strings at runtime.

By contributing you agree that your contribution is licensed under Apache-2.0.
