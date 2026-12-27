# Contribute to the provider

Open an issue before you start a large change.

## Keep private data out

Everything in this repository is public, including its history, pull requests, comments, and CI logs. Don't add any of the following:

- Names of customers, tenants, or people.
- Credentials, tokens, or real account IDs, host names, or resource names.
- Links to internal systems, or internal ticket numbers.
- State files, plans, imported configuration, or debug logs from a real tenant.

Use invented names, such as `example`, and the account ID `123456789012`.

## Add a resource

Document the resource's arguments, its import format, which values are sensitive, and what happens when somebody changes or deletes the item outside Terraform. Test each of those.

Add an example in `examples/resources`, and run `make docs`. CI fails when the pages in `docs` aren't current.

Before you open a pull request, run `make check`.
