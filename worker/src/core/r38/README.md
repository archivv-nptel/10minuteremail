# R25-F03 audit key

The extraction service requires a deployment-supplied audit key (an
independent, cryptographically random secret), passed through
`repositoryOptions.auditSecret` or an explicitly created repository. The
factory rejects an absent or invalid configuration with HTTP 503 after
authentication and does not start a fallback repository with a public key.
The HMAC helpers also require an explicit valid key. Use a dedicated runtime
secret binding when wiring this feature to the Worker, not a source/config
literal and not the authentication signing key.

An audit seal made with a former built-in key must not be treated as trusted.
Do not blindly re-seal historical rows; verify or regenerate them from their
authorized source according to the deployment's retention policy.

This PR has not registered the extraction routes in the production Worker.
The service regression uses a synthetic invoice and does not send it anywhere.
