# Contributing

Please open an issue before substantial provider changes. Every resource must
document its Terraform schema, API mapping, import format, sensitive fields,
drift behavior, and acceptance-test requirements.

Do not include tenant identifiers, credentials, raw provider responses, or
customer data in tests, logs, fixtures, issues, or pull requests.

Run `make check`, `make testacc`, and `make generate` before submitting a pull request. Commit generated documentation and examples; edit schemas/examples rather than generated files under `docs/`.

Acceptance tests use the real Terraform CLI and an isolated local HTTP fixture, enabled by `TF_ACC=1`. They need no tenant credentials and must remain safe to run in forked PRs. Keep fixtures independent of client wire types so tests detect incorrect API field mappings. Live API validation is separate and requires an explicitly approved disposable tenant; never silently use environment credentials for acceptance tests.
