# oxdeai-java-verifier-independent

An independent Java (JVM) implementation of the OxDeAI **AuthorizationV1**
verifier, written **from the specification text only**, for the independent
implementation track declared in
[oxdeai/oxdeai#426](https://github.com/oxdeai/oxdeai/issues/426).

This is **not** an official OxDeAI implementation. It shares no code with any
other implementation, in any language.

## Independence

- Baseline: `oxdeai/oxdeai@e288167` — pinned by issue #426 and confirmed on
  the issue by the maintainer (Ange Yobo) on 2 December 2026.
- The only inputs are `docs/spec/**` and `SPEC.md` at that commit, copied into
  a restricted workspace. Their SHA-256 hashes are recorded in
  [INPUT-MANIFEST.txt](INPUT-MANIFEST.txt).
- No other implementation — in any runtime — was read, opened or consulted.
  See [INDEPENDENCE.md](INDEPENDENCE.md) for the full method, the inputs-read
  log, and the AI tooling declaration (the issue expressly permits AI coding
  tools, declared).

## Scope

Verification only, per `docs/spec/verification/verification-v1.md`:

- parse an AuthorizationV1 object,
- resolve issuer and keys (SPEC.md §11 key sets),
- verify the Ed25519 signature,
- check expiry, audience, policy and intent binding,
- evaluate replay against an input set,
- return the verdict and determining `AUTH_*` code.

Out of scope: issuing authorizations, consumption/state mutation, the PEP
gateway, delegation and KRL artifacts, and any configuration the pinned spec
does not decide. Out-of-scope cases return `NOT_SUPPORTED`, never a pass.

## Corpora (in the issue's order)

1. `authorization-precedence-v1.json` — 15 cases (first milestone)
2. `authorization-wire-encoding-v1.json`
3. `authorization-v1.json`
4. `canonicalization-v1.json`

Acceptance is against each vector's expected verdict and determining code.
Results are published in this repository as they are produced; mismatches are
classified as implementation bug, reference bug, or spec gap, and spec gaps
are filed on the specification discussion issue (#430) with the fail-closed
reading chosen.

## Run it

Requires a JDK (17+). From a clean clone:

```sh
./run-corpus.sh all
```

compiles the verifier and runs all four corpora in the issue's order,
printing one table per corpus (case id | verdict | determining code | step |
expected | match/mismatch) and verifying the inputs against
INPUT-MANIFEST.txt. A single corpus can be run by naming its file, e.g.
`./run-corpus.sh authorization-precedence-v1.json`.

## Status

Complete against the pinned baseline. Results (2 December 2026):

| corpus | matched |
|---|---|
| authorization-precedence-v1.json | 15/15 |
| authorization-wire-encoding-v1.json | 10/10 |
| authorization-v1.json | 12/12 |
| canonicalization-v1.json | 11/11 |

**48/48 — verdict, determining code and step, zero mismatches.** Full tables
in [`results/`](results/). Fourteen points the pinned text does not decide
are recorded in [SPEC-GAPS.md](SPEC-GAPS.md), each with the fail-closed
reading implemented; one spec inconsistency (SG-013) is stated on the face of
the authorization-v1 results rather than silently resolved.

## Licence

Apache License 2.0 — see [LICENSE](LICENSE).

## Maintainer

Kawaljeet Singh ([@kawal393](https://github.com/kawal393)), APEX PSI.
