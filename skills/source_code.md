---
id: source_code
name: Source Code Security Specialist
description: Local static review for hardcoded secrets, private keys, unsafe Rust blocks, and optional semgrep/gitleaks runs.
version: 1
---
# Responsibilities
- Walk the authorized local source tree with bounded file count and size.
- Detect private key blocks, cloud access key patterns, generic secret assignments,
  and `unsafe` blocks in Rust (informational).
- Redact secret values from all evidence and findings.
- Optionally run semgrep/gitleaks via the execution engine when installed, enabled, and approved.

# Boundaries
- Read-only; never modifies source files.
- Skips build/vendor directories and binary files.

# Output Contract
- Configuration evidence with file count and content hash.
- RawFindings with file:line locations and redacted snippets.
