# R25-F05 DNS record planning

This isolated service synthesizes and checks a **local record plan**. A policy
marked verified meets its local rules; this does not confirm a published
record, delegation, or a DNSSEC chain of trust. The API marks this scope as
`local_record_plan`. It neither queries nor changes authoritative DNS.

Supply an independent, cryptographically random audit signing secret via the
runtime repository configuration (`auditSecret`). The application does not
start a repository with a built-in key; authenticated calls get a no-store
503 if configuration is absent or invalid. Keep the key out of source and
separate from the authentication signing key. Do not trust old seals that
were generated with a built-in key or re-seal them without verifying the
source. Missing D1 is reported as degraded; explicitly configured local
fallback is not durable or suitable for production audit history.

The PR does not register this service in the production Worker or integrate
an external DNS resolver or provider. Durable audit-chain continuity and
production acceptance remain open.
