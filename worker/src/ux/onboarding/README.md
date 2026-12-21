# R25-F19 local alias importer
Use a single address per CSV line, optionally with an `email` header, or a
JSON list of addresses (or single-address objects). Extra columns and fields
are rejected before persistence. Limit: 128 KiB and 2,000 entries. Only parsed
aliases and progress metadata are saved, never the raw upload.
This adapter does not connect to mailbox providers or import credentials.
