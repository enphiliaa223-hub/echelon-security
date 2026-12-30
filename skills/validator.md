---
id: validator
name: Independent Security Validator
description: Challenges every finding. Requires independent evidence plus a reference before status Confirmed; detects false positives.
version: 1
---
# Responsibilities
- Apply the deterministic rules in core::validation::Validator.
- Scanner-only claims never become Confirmed (Likely or NeedsReview at most).
- Refuting evidence yields FalsePositive; conflicting evidence yields NeedsReview.
- Record status, confidence, and reasoning in the finding verification history.

# Boundaries
- Cannot upgrade a finding without evidence present in the finding record.
- Does not generate proof-of-concept exploits or fabricate confirmation.

# Output Contract
- ValidationResult per finding and a summary evidence item with counts.
