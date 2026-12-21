# R25-F11 local telemetry metering

The default-off, schema-v1 API records local metric summaries and a sampling
decision. It does not export OTLP, capture spans from live requests, or send
telemetry externally. A sampling decision is not a delivery receipt or proof of
SLO compliance. Request bodies, arbitrary attributes, stacks and error messages
are not accepted. Supply opaque trace IDs and machine-defined names, never
personal data in any field.

Configure the normal Worker, D1 migration, `ENABLE_R25_F11_LOCAL_METERING=true`,
and independently provisioned `PROD_AUTH_SIGNING_SECRET` and
`R25_F11_METER_SIGNING_SECRET` (at least 32 characters after trim). Use signed
production Bearer credentials. Editor can POST metrics or PATCH their status;
viewer can GET; admin can DELETE. All operate only on the signed tenant at
`/api/v2/10minuteremail/r07-telemetry-error-usage-metering-hook/windows`.

POST needs `schemaVersion: 1`, a unique `Idempotency-Key`, a 32-character
lowercase hex trace ID and machine identifiers for service/span names. PATCH
needs version 1 request schema and `expectedVersion`. Metric windows and usage
records transactionally commit together; a retry does not count again.

Open: actual instrumentation, authorized OTLP exporter with privacy controls,
OWN-14 interoperability, hosted CI and CPU overhead measurements.
