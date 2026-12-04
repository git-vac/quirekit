# Quirekit

At retest, a client asks which finding was fixed, what the original assessor actually observed, and whether the second test covered the same conditions. Quirekit is a proposed local evidence compiler for assessment teams answering those questions.

An assessor selects artifacts and records a claim. A reviewer should be able to open the exact supporting excerpt, understand its limitations, and follow the claim through remediation and retest.

**Status — design brief.** The first deliverable is an offline review bundle built from a fictional assessment.

## First case

An assessor records a tenant-isolation finding supported by a request trace and an independently captured state change. A second assessment records a denial. If the second test used a different identity or fixture, the report should flag the mismatch and leave the finding open for review.

## Bundle design

| Component | Purpose |
| --- | --- |
| Evidence manifest | Record artifact hashes, collection context, stable IDs and excerpt locations |
| Finding record | Link each claim to selected evidence and identify the reviewer |
| Retest comparison | Check identity, operation and fixture compatibility before proposing a disposition |
| Export | Produce a portable HTML report and a manifest for the selected, redacted artifacts |

Original and redacted artifacts need distinct identities. Hashes can detect changes against a trusted manifest. Reviewer attribution and provenance require their own records.

## Proposed stack

Use **Rust** with **clap** for the CLI and **Serde** for versioned manifests. Start with a directory bundle and static HTML so reviewers can work offline. Add **SQLite** when cross-engagement queries become useful. An optional AI assistant could draft evidence-linked summaries from explicitly selected excerpts, with human review before export.

## Release criterion

Build a bundle, open it on another machine, verify its references, and detect a modified artifact. Ship comparable and inconclusive retest fixtures so reviewers can see how each judgment was reached.
