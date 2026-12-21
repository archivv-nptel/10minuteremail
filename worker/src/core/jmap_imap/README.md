# R25-F08 bridge session management

The authenticated route at `/api/v2/10minuteremail/jmap-imap-edge-bridge-protocol`
manages metadata only. It does not access mailboxes, open network connections,
establish JMAP/IMAP protocol sessions or enforce runtime isolate limits. CPU/RAM
fields are validated requests; `active` means an active saved record.

Disabled by default. Needs the Worker’s usual site configuration and D1,
the R25-F08 migration for existing installations, `ENABLE_R25_F08_SESSION_API=true`,
and separate configured production auth and R25-F08 session signing secrets
(at least 32 characters after trimming). Never commit secrets.

Use a signed production Bearer token. Viewer can read; editor can create, edit,
or remove sessions. Use `schemaVersion: 1` and a distinct `Idempotency-Key` for a
new POST. PATCH requires `expectedVersion`; cursors cannot be moved backwards.
GET `/<id>/progress` streams saved metadata changes for up to 10 seconds, not
mail data. Opaque external state needs an explicit mapping and is not guessed.

Outstanding: authorized JMAP Core/Mail implementation, IMAP TLS transport,
provider fallback, real sandbox quotas, OWN-18 contracts, hosted CI and
throughput/cold-start tests.
