# Analysis Intelligence 2.0

This local batch extends VirusSense without executing samples or contacting a
network service. Existing archive traversal, double-extension and nested-archive
checks are preserved; they are not reimplemented in this batch.

## Delivered improvements

1. Custom-rule ID and duplicate-ID linting.
2. Empty-group and zero-min-evidence linting.
3. Duplicate-tag detection within a group.
4. Assignment-aware dry-run coverage for repeated tags across groups.
5. Insufficient-distinct-tag detection.
6. Duplicate rule-signature detection.
7. Bounded 256-entry lint/coverage output with explicit truncation uncertainty.
8. Dry-run evaluation on a copy of the analysis result.
9. Per-rule matched/unmatched coverage.
10. Matched evidence counts for custom rules.
11. Plain-language score-category explanations.
12. Raw-versus-capped score explanation.
13. Bounded delay-import descriptor and name-table parsing.
14. Delay-import function and ordinal notes with malformed-name warnings.
15. Exception-directory entry validation and a plain-language semantic diff summary.

## Rule insights

The CLI analyzes custom rules after built-in rules and before custom-rule
scoring. `analyzeRuleInsights` lints the rule set and evaluates a copy of the
current result. It never modifies the caller's result and returns an error if
the dry-run exceeds its safety budget.

The resulting data is serialized inside the JSON `understanding` object as
`rule_issues`, `rule_coverage`, `matched_rules`, and `score_explanations`.
The same information appears in HTML, Markdown, CLI `--explain`, and the ImGui
**Understand** tab.

A coverage result is a dry-run observation, not a guarantee that a rule is
correct. Lint warnings require review; they do not automatically disable a rule.

## Deep PE additions

The deep PE pass now inspects:

- delay-import descriptors, DLL names, import name tables, function names and
  ordinals, with descriptor/function/byte caps;
- exception-directory records, including begin/end/unwind RVA consistency.

Both passes require complete, contiguous, file-backed directory mappings. A
delay import is recorded as an observation, not automatically as malware.
Malformed structures produce bounded notes or evidence.

## Plain-language diff

Semantic JSON diff now includes a plain-language summary for score and category
changes. A higher or lower score is only a heuristic comparison, not proof of
malicious intent or safety.

## Verification

`tests/research_tests.cpp` covers rule linting, dry-run non-mutation and coverage,
score/rule fields in Understanding Mode, a synthetic delay-import and exception
PE fixture, and plain-language diff output. `tests/run_integration.py` checks
the new JSON fields and custom-rule coverage serialization.
