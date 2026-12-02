# SPEC-GAPS — OxDeAI #426 independent Java verifier

Points where the pinned spec text (oxdeai/oxdeai@e288167: `SPEC.md` +
`docs/spec/**`) does not decide an outcome, plus internal inconsistencies
found while implementing. For each point this implementation chose the
fail-closed reading. These are candidates for #430 register entries; nothing
has been posted anywhere.

## JV-001 — No determining code for a non-object artifact or unparseable input (verification-v1.md §5 step 1, §10.1)

§5 step 1 says a non-object/unparseable artifact MUST NOT verify, but §10.1
assigns no code to step 1. Chosen: `AUTH_MISSING_FIELD` at step 1 (no corpus
case exercises this).

## JV-002 — Missing required field vs missing signature: one code, two steps (verification-v1.md §5 steps 2/5, §10.1)

§10.1 assigns `AUTH_MISSING_FIELD` to both step 2 and step 5. A missing
`expiry`/`expires_at` pair is reported at step 5 (field resolution per
authorization-v1.md §5); other missing required fields at step 2. A missing
`signature` is reported at step 2 (it is a required field); a missing
`signature.sig`/`signature.alg`/`signature.kid` at step 5.

## JV-003 — Wrong JSON types for required fields (verification-v1.md §5 step 2)

Step 2 mandates presence but does not name the code for a present field of
the wrong type. Chosen: `AUTH_MISSING_FIELD` for core string/integer fields
and the optional signed `version`/`nonce`; `AUTH_SIGNATURE_INVALID` for
unsigned legacy fields (`policy_version`, `state_snapshot_hash`,
`engine_signature`), which §5 of authorization-v1.md says are never trusted
inputs to verification.

## JV-004 — `AUTH_KEY_INACTIVE` evaluated at `now`, not at `issued_at` (verification-v1.md §5 step 9; SPEC.md §11)

Step 9 reads "the resolved key is inactive or outside its validity window
at verification time". "Verification time" is read as the trusted `now`
input (the only time a verifier holds). SPEC.md §11's "valid at issuance
time" is a key-set publication rule for issuers. The precedence corpus
confirms the `now` reading (p-008: `not_after` 1754000000 < now 1755000000,
signature otherwise valid).

## JV-005 — Nested-encoding preimage when top-level `alg`/`kid` are also present (authorization-v1.md §5, "Signing preimage")

The preimage rule includes `signature:{alg,kid}` in the signed object only
"when top-level alg/kid are not both present". When both are present, the
signature object is excluded entirely (the ambiguity rule of §6.1 then
requires the two pairs to be equal). This reading is confirmed by corpus
case w-003 (top-level pair present, verifies) and w-002b (top-level `alg`
disagrees with `signature.alg`, fails at step 10).

## JV-006 — Flat encoding with only `expires_at` present (authorization-v1.md §5, expiry rules 2–4)

Rule 3 of Expiry field resolution addresses this shape directly: an
artifact carrying only `expires_at` MUST be rejected with
`AUTH_MISSING_FIELD`, and that is what this implementation does (at step
5, the signed `expiry` field being absent). The tension recorded here is
between the surrounding rules as written: rule 2 says the flat preimage
signs `expiry`, never `expires_at`, while rule 4 says `expires_at` alone
is the effective expiry "for that artifact" — so absent rule 3, a flat
artifact carrying only `expires_at` would have an unsigned effective
expiry. Rule 3 is what decides the shape; this entry records the tension,
not an undecided outcome. No corpus case exercises this.

## JV-007 — Wire corpus `expected.codes` semantics vs §14 determining code (authorization-wire-encoding-v1.json file note; authorization-v1.md §14)

The wire corpus file states `expected.codes` is "the exact set of distinct
normative codes expected for the vector", while §14 defines a match on
verdict + determining code (`expected.codes[0]`). Conformance here compares
the determining code only, per §14. (This implementation emits exactly one
determining code per case; no case produced a second normative code except
the diagnostic recorded in JV-013.)

## JV-008 — Canonicalization of a `ts` key nested inside arrays/objects under other keys (canonicalization-v1.md §7.1)

§7.1 rejects a non-safe-integer `ts` "anywhere it appears in a signed
object". This implementation applies the `ts` check at every object level,
including objects nested inside arrays. Corpus cases i3/i4 exercise the
top level only.

## JV-009 — Step 16 replay wording vs pre-execution consumption (verification-v1.md §5 step 16)

Step 16 is written as a post-signature check ("has not already been
consumed"), while §6 of the same document and authorization-v1.md §13
require atomic consumption before execution. Verification here is pure: the
verifier tests membership in an injected consumed-set and consumes nothing;
the atomic mark-and-execute obligation belongs to the enforcement point.
(Ange's #426 clarification — docs/spec/** wins over SPEC.md §4/§8 on
ordering, consumption out of scope — is consistent with this reading; no
register entry needed for the SPEC.md conflict itself.)

## JV-010 — Duplicate keys inside key-set / options objects (SPEC.md §11)

The key-set model does not state behaviour for duplicate `kid` entries
within one issuer's key set, or duplicate keys in verifier configuration.
Fail-closed choice: an ambiguous key resolution (two matching entries)
fails at step 8 with `AUTH_KID_UNKNOWN`; duplicate keys in an artifact fail
at step 1.

## JV-011 — Legacy engine fields (`policy_version`, `state_snapshot_hash`, `engine_signature`) in nested artifacts (authorization-v1.md §5)

The legacy-fields paragraph is written for the flat engine shape. For a
nested artifact carrying these fields unsigned, this implementation applies
the same rule as flat: presence is tolerated, values are never trusted, and
`authorization_id` (when present) MUST equal `auth_id`.

## JV-012 — `NOT_SUPPORTED` has no corpus representation (conformance-v1.md §4, §9)

Conformance §4 permits a track to declare cases out of scope, reported as
`NOT_SUPPORTED` and never as PASS. None of the four corpora at e288167
contains a case this implementation declares out of scope: all 48 cases are
in scope and were run.

## JV-013 — `auth-expiry-wins-over-expires-at`: §14 table code conflicts with §5 rule 5 (authorization-v1.md §5 rule 5, §14; verification-v1.md §9.1)

The artifact (nested encoding) carries `issued_at=1712448000`,
`expiry=1712447100` and `expires_at=9999999999`, both expiry fields
signature-covered; the signature verifies over both values, and the case
fixes now=1712448050. §5 rule 5 attaches `AUTH_SIGNATURE_INVALID` to
"expires_at != expiry", but that rule's stated rationale ("unsigned or
duplicated data contradicts the signed value") is written for data outside
the signature; for the nested encoding both fields are signed (rule 4), so
no unsigned-alias contradiction arises. §9.1 of verification-v1.md is
where the determining-code/diagnostics distinction lives (additional codes
are diagnostics and MUST NOT be presented as the determining code); §14's
correspondence table maps the case to `EXPIRED` only. Per the acceptance
rules (verdict + determining code per §9.1), the determining code is
`AUTH_EXPIRED` at step 11 (now=1712448050 is past the effective expiry
1712447100, `expiry` taking precedence per §5 rule 5); the
`AUTH_SIGNATURE_INVALID` reading is recorded as a diagnostic in the results
file. Classification: spec inconsistency (internal), not an implementation
bug and not a corpus error — the corpus's own §14 mapping is followed.

## JV-014 — authorization-v1.json carries no `verifier_options` (authorization-v1.md §14)

Unlike the precedence and wire corpora, authorization-v1.json defines no
verifier inputs. The inputs used for the run are declared in
`results/authorization-v1.results.md`: now=1712448050 (the value named in
the corpus's own `auth-expiry-wins-over-expires-at` description),
expectedAudience="pep-gateway.local", no expectedIssuer/expectedPolicyId,
one trusted key set for issuer "issuer-1" built from the corpus's top-level
`keys` array, empty replay set, default skew 300s. §14 says outcomes are
recorded at the PEP; the audience and the binding inputs
(`proposed_action`/`state_snapshot`, supplied per case in the corpus)
follow from that.
