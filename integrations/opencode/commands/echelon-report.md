---
description: Re-verify an Echelon job and render a report (simple, technical, bounty, enterprise, research)
agent: echelon
---

Load the `echelon-evidence-reporting` skill (or delegate to the
`echelon-evidence` subagent when appropriate).

Job ID or options supplied by the user: `$ARGUMENTS`

Steps:

1. Run `echelon --root . validate <job-id>` and `echelon --root . audit verify`.
   Quote the real output. If audit verification fails (exit 3), stop and
   report it.
2. If no report kind was given, ask the user to choose: `simple`, `technical`,
   `bounty`, `enterprise`, or `research`.
3. Run `echelon --root . report <job-id> --kind <kind>`. Report the written
   file path.
4. Summarize findings with validator status (`Confirmed`, `Likely`, `Needs
   Review`, `False Positive`, `Informational`), severity, confidence, evidence
   IDs, and limitations. For `bounty`, mention the local disclosure draft
   marked `DRAFT — NOT SENT`; never send it.

If the job ID is missing, run `echelon --root . status` and ask the user which
job to report. Never fabricate or simulate CLI output.
