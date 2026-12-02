# authorization-v1
# OxDeAI #426 independent Java (JVM) verifier — corpus run
# Baseline: oxdeai/oxdeai@e288167 (inputs verified against INPUT-MANIFEST.txt, all OK)
# Date: 2026-12-02 (Australia/Sydney)
# Command: ./run-corpus.sh authorization-v1.json

Note (JV-013): case auth-expiry-wins-over-expires-at carries a diagnostics line. The artifact carries issued_at=1712448000, expiry=1712447100 and expires_at=9999999999, both expiry fields signature-covered in the nested encoding, with now=1712448050 as fixed by the case. verification-v1.md section 9.1 treats additional codes as diagnostics rather than the determining code; authorization-v1.md section 14 maps this case to EXPIRED only. Per the acceptance rules the determining code is AUTH_EXPIRED (step 11) and the AUTH_SIGNATURE_INVALID reading is recorded as a diagnostic and as SPEC-GAPS entry JV-013. Verdict and determining code match the corpus.

== authorization-v1.json (authz) ==
declared verifier inputs (JV-014): now=1712448050, expectedAudience=pep-gateway.local, expectedIssuer=(none), expectedPolicyId=(none), trustedKeySets=[issuer-1 <- corpus "keys"], consumedAuthIds={}, maxFutureIssuedAtSkewSeconds=300

| case id | verdict | determining code | step | expected | match/mismatch |
|---|---|---|---|---|---|
| auth-allow-valid | ALLOW | - | - | ALLOW | match |
| auth-expired | DENY | AUTH_EXPIRED | 11 | DENY / EXPIRED -> AUTH_EXPIRED | match |
| auth-intent-mismatch | DENY | INTENT_HASH_MISMATCH (PEP binding, artifact valid) | 15 | DENY / INTENT_HASH_MISMATCH -> INTENT_HASH_MISMATCH (PEP binding, artifact valid) | match |
| auth-intent-action-match-1 | ALLOW | - | - | ALLOW | match |
| auth-expiry-wins-over-expires-at | DENY | AUTH_EXPIRED | 11 | DENY / EXPIRED -> AUTH_EXPIRED | match |
  diagnostics for auth-expiry-wins-over-expires-at: AUTH_SIGNATURE_INVALID
| pb-trust-oxdeai-key-allow | ALLOW | - | - | ALLOW | match |
| pb-trust-provider-key-rejected | DENY | AUTH_KID_UNKNOWN | 8 | DENY / UNKNOWN_KID -> AUTH_KID_UNKNOWN | match |
| auth-invalid-signature | DENY | AUTH_SIGNATURE_INVALID | 10 | DENY / INVALID_SIGNATURE -> AUTH_SIGNATURE_INVALID | match |
| sb-auth-allow-valid | ALLOW | - | - | ALLOW | match |
| sb-auth-state-mismatch | DENY | STATE_HASH_MISMATCH (PEP binding, artifact valid) | 15 | DENY / STATE_HASH_MISMATCH -> STATE_HASH_MISMATCH (PEP binding, artifact valid) | match |
| pep-auth-forged | DENY | AUTH_SIGNATURE_INVALID | 10 | DENY / INVALID_SIGNATURE -> AUTH_SIGNATURE_INVALID | match |
| sb-auth-missing-state-hash | DENY | AUTH_MISSING_FIELD | 2 | DENY / STATE_HASH_MISSING -> AUTH_MISSING_FIELD | match |

matched 12/12
