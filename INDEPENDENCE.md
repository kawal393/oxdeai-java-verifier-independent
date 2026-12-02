# Independence record — OxDeAI #426, Java (JVM) track

This file is the public record of how this implementation was produced. It is
part of the deliverable: the track exists to prove that the AuthorizationV1
specification can be implemented from its text alone, by a party who has not
seen any other implementation.

## Declaration

- Track declared by @kawal393 on
  [oxdeai/oxdeai#426](https://github.com/oxdeai/oxdeai/issues/426#issuecomment-7328241736)
  on 2 December 2026.
- Baseline confirmed by the maintainer on the same issue, 2 December 2026:
  **`e288167`**. (The commit `b687dd3` descends from it and `docs/spec/**`,
  vectors included, is byte-identical across both; one divergence in the
  top-level `SPEC.md` replay description was identified by the maintainer,
  who ruled that `docs/spec/**` wins. Replay consumption is out of this
  track's scope in any case.)
- Repository history: this repository's history is a single publication import. The implementation was developed in the restricted workspace described below and published here as one import; the commit history is not an incremental public development history.
- This implementation was written from the specification text only.

## Allowed inputs — the complete list

Copied from `oxdeai/oxdeai@e288167` into a restricted workspace before any
code was written. SHA-256 for every file: [INPUT-MANIFEST.txt](INPUT-MANIFEST.txt).

- `SPEC.md` (for the §11 key sets)
- `docs/spec/**` — including `docs/spec/verification/verification-v1.md`,
  `docs/spec/core/canonicalization-v1.md`,
  `docs/spec/artifacts/authorization-v1.md`, the conformance documents, and
  the test-vector corpora under `docs/spec/test-vectors/`.

## What was NOT read

- No source code of the reference implementation or of any other track, in
  any language (no `packages/`, no harnesses, no scripts, no third-party
  verifier repositories).
- No differential output from the reference implementation. Acceptance is
  against each test vector's expected verdict and determining code, as the
  issue specifies; a reference differential is additional evidence only and
  would be run by a maintainer, not by us.
- Web and GitHub access during implementation is restricted to issues #426
  and #430 of oxdeai/oxdeai and this repository.

## Method

1. The allowed inputs were copied on their own; the rest of the upstream
   repository was never cloned.
2. Every input file's SHA-256 was recorded at copy time (INPUT-MANIFEST.txt);
   the corpus runner verifies inputs against the manifest before a run.
3. Implementation order: strict JSON text parser → canonicalization-v1 →
   the 16-step verification sequence of `verification-v1.md` §5 → corpus
   runner.
4. Where the pinned text does not decide a point, the fail-closed reading is
   implemented and the gap is recorded for filing on #430 with its section
   reference. One known example at the start: the step-11 temporal check
   discussed on #430 on 30 November 2026 is **not** in the pinned text and is
   therefore **not** implemented.

## AI tooling declaration

The issue expressly permits AI coding tools, declared. This implementation
was produced with the assistance of an AI coding assistant (Muse, by Meta),
directed by the maintainer, working inside the restricted workspace described
above. The restriction applies to the assistant exactly as it would to a
human implementer: its only OxDeAI inputs are the files listed in this
document.

## Inputs-read log

Maintained in order, appended as the work proceeds.

- 2026-12-02 — Issue #426 and #430 read in full (permitted discussion inputs).
- 2026-12-02 — Upstream tree listing at `e288167` enumerated **by path only**
  to select the allowed inputs; no file outside the allowed set was opened.
- 2026-12-02 — The 22 allowed input files copied; hashes recorded in
  INPUT-MANIFEST.txt.
- 2026-12-02 — Implementation read, in order: `docs/spec/core/canonicalization-v1.md`,
  `docs/spec/verification/verification-v1.md`,
  `docs/spec/artifacts/authorization-v1.md`, `SPEC.md` (§11 key sets),
  `docs/spec/conformance/conformance-v1.md`,
  `docs/spec/conformance/test-vectors-v1.md`, and the four corpora under
  `docs/spec/test-vectors/`.
- 2026-12-02 — Corpora run against the finished implementation. Results:
  precedence 15/15, wire-encoding 10/10, authorization-v1 12/12,
  canonicalization 11/11 — 48/48, verdict, determining code and step.
  Full tables in `results/`. Inputs re-verified against INPUT-MANIFEST.txt
  before and after the runs: 22/22 hashes match.
- 2026-12-02 — Fourteen points the pinned text does not decide were recorded
  in SPEC-GAPS.md, each with the fail-closed reading implemented; they are
  filed on the specification discussion (#430) as that register directs.
