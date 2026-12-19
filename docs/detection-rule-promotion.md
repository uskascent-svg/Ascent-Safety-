# Detection rule verification and promotion

## Current production boundary

The core catalog contains 303 entries. They remain disabled drafts; this branch does not enable any of them. The three Windows endpoint candidates are:

- `AS-CORE-0301` — encoded PowerShell command marker (ATT&CK T1059.001).
- `AS-CORE-0302` — scheduled task targeting a temporary-path PowerShell script (ATT&CK T1053.005).
- `AS-CORE-0303` — rundll32 command referencing an image extension (ATT&CK T1218.011).

The branch adds synthetic positive and benign-negative regression fixtures for these three conditions. Tests temporarily evaluate copies of the rules as enabled so that candidate matching logic is exercised, while asserting that the actual catalog still has zero enabled production rules. Synthetic fixtures are not a substitute for representative telemetry and do not establish production precision, recall, or false-positive rate.

## Required promotion evidence

A rule must not be promoted until its owner attaches all of the following:

1. **Source contract** — documented telemetry provider, schema/version, required fields, timestamp semantics, and missing-field behavior. The normalizer must not invent identity, action, or asset fields.
2. **Positive dataset** — independently labeled examples that should match, with source provenance and timestamps.
3. **Benign-negative dataset** — realistic administrative and business-as-usual examples that must not match. Include common software, maintenance, automation, and administrator behavior.
4. **ATT&CK mapping** — technique/sub-technique verified against the actual behavior, not copied from a broad title.
5. **Evaluation report** — confusion matrix, precision, recall, false-positive rate, false-negative review, and sample counts. Report results by source/OS/environment where meaningful. Split by host/time or campaign to reduce leakage.
6. **Tuning record** — thresholds, exclusions, evidence fields, and known limitations. Avoid broad allow-lists that hide whole attack classes.
7. **Human review** — a second analyst signs off on the dataset, rule logic, ATT&CK mapping, metrics, and response playbook.
8. **Promotion record** — owner, reviewer, date, catalog version, and rollback plan. Only then set lifecycle to `production` and `enabled: true`.

Do not use a universal numerical threshold for every rule: the owner must define acceptable false-positive and detection targets for the relevant source and operational impact before running evaluation. A high-impact rule with a noisy benign baseline must remain in shadow/test until tuned.

## CI expectations

- Catalog schema, duplicate IDs, maximum count, lifecycle, and enabled-state checks must pass.
- Every candidate promoted to production must have positive and benign-negative fixtures.
- Candidate regression tests must demonstrate expected matches and non-matches.
- Production candidates must have non-empty, reviewed ATT&CK technique IDs and a playbook.
- A production-rule change must include its evaluation report and reviewer approval in the pull request.
- Draft/test/shadow/review/retired rules remain non-alerting.

The existing evaluator already fails closed: only explicitly enabled `production` rules can fire. This branch strengthens that boundary in code: an enabled production rule must carry ATT&CK mapping, a playbook, last-tested date, a distinct reviewer, positive and benign-negative sample counts, precision, recall, and false-positive rate.
