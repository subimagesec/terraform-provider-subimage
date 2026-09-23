# Contributing

Please open an issue before substantial provider changes. Every resource must
document its Terraform schema, API mapping, import format, sensitive fields,
drift behavior, and acceptance-test requirements.

Do not include tenant identifiers, credentials, raw provider responses, or
customer data in tests, logs, fixtures, issues, or pull requests.

Run `make check` before submitting a pull request. Acceptance tests require an
explicit disposable tenant and `TF_ACC=1`.
