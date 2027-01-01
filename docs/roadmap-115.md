# VirusSense offline analysis roadmap: 115 items

This is a planning backlog, not a completion claim. Existing features may
overlap with an item. Every item requires implementation, review, tests, and
documentation before it is described as done. The first delivered batch is
Understanding Mode 1.0 and Analysis Intelligence 2.0; see `understanding-mode.md`
and `analysis-intelligence-2.md`.

All work is offline and static by default. Samples are data, never executed.
No item authorizes SAC/WDAC bypass, trust-store changes, sample execution,
external upload, or unlicensed decompiler integration.

## Analysis and intelligence (1-20)

1. Add a local plain-language explanation catalog.
2. Add per-tag evidence explanations.
3. Calibrate confidence with labeled regression cases.
4. Propagate parser uncertainty into explanations.
5. Record possible false-positive reasons.
6. Explain rule precedence and overlapping hits.
7. Show score contributions in ordinary language.
8. Add evidence-strength metadata.
9. Make deterministic tie-breaking explicit.
10. Add offline custom-rule linting.
11. Add rule coverage reporting.
12. Add custom-rule dry-run validation.
13. Simulate rules without executing samples.
14. Add SHA-256 allowlisting with an audit log.
15. Add allowlist expiration metadata.
16. Add a local allowlist approval workflow.
17. Add plain labels to behavior mappings.
18. Keep ATT&CK-style labels explicitly non-attributive.
19. Add IOC context explanations.
20. Add plain-language sample comparison.

## Parsers and formats (21-40)

21. Improve PE32 and PE32+ structural validation.
22. Detect overlapping PE sections.
23. Resolve import ordinals with a local database.
24. Parse delay-import metadata.
25. Parse exception-directory metadata.
26. Add bounded resource-directory metadata.
27. Explain TLS callback structures.
28. Validate Authenticode structures without changing trust.
29. Display offline certificate-chain information without trust changes.
30. Explain PDB path findings.
31. Add Rich header parsing.
32. Add optional static .NET metadata and IL inspection.
33. Add a script tokenizer.
34. Explain PowerShell commands in plain language.
35. Explain batch commands in plain language.
36. Add static JavaScript analysis.
37. Add bounded VBA deobfuscation.
38. Improve archive traversal detection.
39. Improve double-extension detection.
40. Bound nested archive recursion.

## Detection, rules, and scoring (41-60)

41. Support a bounded local YARA-compatible rule subset when available.
42. Add rule versioning.
43. Add rule provenance metadata.
44. Add rule hash pinning.
45. Validate offline rule packages.
46. Keep automatic updates disabled by default.
47. Add scoring-calibration regression cases.
48. Document per-category score caps.
49. Explain score caps in reports.
50. Suppress benign-looking hits only with explicit evidence.
51. Add a high-confidence-only display mode.
52. Add sensitive-data redaction.
53. Improve IOC deduplication.
54. Normalize IOC context without losing originals.
55. Explain entropy outliers.
56. Add a local packer-signature database.
57. Add API call-sequence rules.
58. Add registry-persistence rules.
59. Classify network endpoints with local data.
60. Add plain-language verdict labels.

## Understanding and accessibility (61-75)

61. Deliver Understanding Mode 1.0 (implemented in the first batch).
62. Add a Ctrl+U Understanding Mode shortcut.
63. Add explanation commands to the command palette.
64. Add an accessible high-contrast theme.
65. Add screen-reader-friendly text export.
66. Add plain-language tooltips.
67. Add collapsible technical details.
68. Add searchable evidence explanations.
69. Add confidence filters.
70. Add uncertainty filters.
71. Persist the Understanding Mode preference.
72. Add profile-specific explanation verbosity.
73. Add recent-file plain-language previews.
74. Add a workspace batch plain-language summary.
75. Add an accessible HTML report layout.

## Workspace and export (76-85)

76. Add multi-sample plain-language comparison.
77. Add local workspace risk-trend summaries.
78. Explain duplicate-sample relationships.
79. Add plain-language cluster reasons.
80. Add explanation notes to bookmarks.
81. Add an HTML report table of contents.
82. Add a Markdown table of contents.
83. Version the Understanding Mode JSON schema.
84. Add export audit metadata.
85. Harden atomic report replacement.

## Reliability, security, and tests (86-105)

86. Fuzz deeply nested JSON.
87. Fuzz custom-rule documents.
88. Fuzz PE directory mappings.
89. Fuzz archive structures.
90. Fuzz document containers.
91. Maintain a deterministic malformed-input corpus.
92. Add expected-explanation regression cases.
93. Test confidence boundaries.
94. Test HTML injection resistance.
95. Test Markdown injection resistance.
96. Test Unicode path aliases.
97. Test case-sensitive directory behavior.
98. Test nonzero analyzer partial-report rejection.
99. Test custom-rule cache races.
100. Test resource-budget enforcement.
101. Test cooperative cancellation.
102. Test stale worker-result rejection.
103. Test the offline network policy.
104. Test that samples are never executed.
105. Document SAC compatibility without bypasses.

## Ghidra and advanced static views (106-115)

106. Add a plain-language Ghidra pseudocode summary.
107. Label decompiler uncertainty.
108. Explain the selected function in ordinary language.
109. Add a plain-language call-graph view.
110. Add a plain-language CFG view.
111. Add xref explanation filters.
112. Strengthen reusable Ghidra project validation.
113. Test decompile cache identity.
114. Test pseudocode export escaping.
115. Add an offline Ghidra diagnostics guide.
