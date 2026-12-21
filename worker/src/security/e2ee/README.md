# R25-F18 vault adapter: server-managed encryption at rest
This adapter receives plaintext and holds server-side key material. It is not
zero-knowledge or client-only end-to-end encryption. It is not mounted as a
production endpoint. Only sealed records can be unsealed. Quarantined records
must be explicitly restored by an authorized actor before use. The historical
`shredded` state is an application tombstone, not cryptographic erasure: the
soft-delete operation retains the stored ciphertext and audit row.
