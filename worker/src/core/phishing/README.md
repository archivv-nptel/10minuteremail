# R25-F06 defensive scan records

The detector checks text and URL metadata offline. It does not open links,
follow redirects, execute attachments, or call external services.

For privacy, `run.urls` contains unique HTTP(S) origins, not full URLs.
Userinfo, paths, queries and fragments are discarded from this field after
classification, and malformed or non-HTTP(S) values are omitted. The HTTP(S)
origin itself may still be sensitive; don't render stored origins as active
links. Existing rows are redacted at read time, not rewritten on disk. Any
deployment with historical rows should handle them under its data retention
policy. This change doesn't remove existing sender, subject or signal
metadata and doesn't represent full message anonymization.

The feature is not registered in the production Worker.
