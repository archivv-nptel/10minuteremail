# R25-F04 encrypted mailbox vault

The current design encrypts vault entries **at rest**, using server-managed
keys. The Worker receives plaintext for sealing and can decrypt entries for
rotation. This is not client-only, end-to-end or zero-knowledge encryption.
Do not register or market these routes as a zero-knowledge mode.

The isolated API requires an explicitly configured repository. An absent
repository returns 503 rather than silently creating an ephemeral vault.
Health tests the actual D1 table and reports local fallback when storage is
missing. New seals against a configured D1 store are acknowledged only after a
successful insert. Explicit memory-only repositories remain for local tests.
Durability for other mutations and a client-only key lifecycle are outstanding. API responses are no-store.

The legacy feature route name is unchanged for compatibility. R25-F04 is not
registered in the production Worker in this PR.
