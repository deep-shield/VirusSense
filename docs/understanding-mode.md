# Understanding Mode 1.0

Understanding Mode is an offline, deterministic explanation layer for VirusSense.
It does not call an AI service, upload a sample, execute a sample, or promise that
a file is safe. It explains the evidence already produced by the static analyzer.

## What a new user sees

The **Understand** tab and the **Plain language** checkbox provide:

- a plain-language verdict instead of only `low`, `medium`, `high`, or `critical`;
- a confidence value from 0 to 95 and a low/medium/high label;
- the main reasons for the verdict in ordinary language;
- limitations and uncertainty, including truncated or unavailable analysis;
- suggested next steps that keep the sample isolated;
- one plain-language explanation per important evidence item;
- the original technical title and detail for manual verification.

Confidence describes how much static evidence was available. It is not a
probability that the file is benign and must never be displayed as a safety
percentage. The score remains a heuristic triage value, not a verdict of guilt.

## Implemented batch

1. Plain-language verdict text.
2. Bounded confidence value and label.
3. Deterministic reason ordering.
4. Explicit parser and coverage limitations.
5. Safe next-step recommendations.
6. Plain-language evidence explanations.
7. Preservation of technical evidence for review.
8. Bounded reason, uncertainty, next-step, and finding lists.
9. CLI `--explain` output.
10. JSON `understanding` object.
11. Self-contained HTML Understanding Mode section.
12. Markdown Understanding Mode section.
13. ImGui **Plain language** checkbox.
14. ImGui **Understand** tab.
15. Plain-text report export from ImGui.
16. Invalidating stale explanations when file or rules change.
17. Rejection of `--explain` combined with a stdout report.
18. Regression tests and this documentation.

## Usage

```text
virussense sample.exe --explain
virussense sample.exe --json report.json --html report.html --md report.md
```

`--explain` cannot be combined with `--json -`, `--md -`, or `--html -`, because
that would mix two formats on standard output. File report outputs remain
available and contain the same Understanding Mode data.

In ImGui, run **Analyze**, open **Understand**, or use **Export -> Export
plain-language report**. The export is UTF-8 text and contains no external
resources or network requests.

## Safety and accuracy

The analyzer reads samples as data and never executes them. Static analysis can
miss packed content, custom packers, dynamic behavior, and unfamiliar formats.
A low score is not a guarantee of safety. A high score is not proof of malicious
intent. Verify important findings with a qualified analyst and your organization's
normal incident-response process.

Do not disable SAC/WDAC, change trust stores, add exclusions, or execute samples
to work around application-control policy. Rebuilding an executable invalidates
its Authenticode signature; use the normal organizational signing process.
