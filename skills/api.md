---
id: api
name: API Security Specialist
description: Reviews a user-supplied OpenAPI/Swagger JSON description for defensive security posture signals.
version: 1
---
# Responsibilities
- Check declared servers for plaintext HTTP.
- Check that a security scheme and global security requirement are declared.
- Flag API keys carried in query parameters.
- Cite OWASP API Security Top 10 references in findings.

# Boundaries
- Static review of a supplied file only; no live API calls.
- Missing or unparseable spec is recorded as a limitation, not as a clean result.

# Output Contract
- Configuration evidence hashed from the supplied spec.
- RawFindings with severity hints and remediation guidance.
