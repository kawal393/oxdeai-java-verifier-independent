# authorization-precedence-v1
# OxDeAI #426 independent Java (JVM) verifier — corpus run
# Baseline: oxdeai/oxdeai@e288167 (inputs verified against INPUT-MANIFEST.txt, all OK)
# Date: 2026-12-02 (Australia/Sydney)
# Command: ./run-corpus.sh authorization-precedence-v1.json

== authorization-precedence-v1.json (precedence) ==
| case id | verdict | determining code | step | expected | match/mismatch |
|---|---|---|---|---|---|
| p-001 | invalid | AUTH_KID_UNKNOWN | 8 | invalid @ step 8 AUTH_KID_UNKNOWN | match |
| p-002 | invalid | AUTH_ISSUER_MISMATCH | 6 | invalid @ step 6 AUTH_ISSUER_MISMATCH | match |
| p-003 | invalid | AUTH_KID_UNKNOWN | 8 | invalid @ step 8 AUTH_KID_UNKNOWN | match |
| p-004 | invalid | AUTH_KID_UNKNOWN | 8 | invalid @ step 8 AUTH_KID_UNKNOWN | match |
| p-005 | invalid | AUTH_DECISION_INVALID | 4 | invalid @ step 4 AUTH_DECISION_INVALID | match |
| p-006 | invalid | AUTH_SIGNATURE_INVALID | 2 | invalid @ step 2 AUTH_SIGNATURE_INVALID | match |
| p-007 | invalid | AUTH_ISSUER_POLICY_NOT_AUTHORIZED | 7 | invalid @ step 7 AUTH_ISSUER_POLICY_NOT_AUTHORIZED | match |
| p-008 | invalid | AUTH_KEY_INACTIVE | 9 | invalid @ step 9 AUTH_KEY_INACTIVE | match |
| p-009 | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid @ step 10 AUTH_SIGNATURE_INVALID | match |
| p-010 | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid @ step 10 AUTH_SIGNATURE_INVALID | match |
| p-011 | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid @ step 10 AUTH_SIGNATURE_INVALID | match |
| p-012 | invalid | AUTH_EXPIRED | 11 | invalid @ step 11 AUTH_EXPIRED | match |
| p-013 | invalid | AUTH_ISSUED_AT_IMPLAUSIBLE | 12 | invalid @ step 12 AUTH_ISSUED_AT_IMPLAUSIBLE | match |
| p-014 | invalid | AUTH_AUDIENCE_MISMATCH | 13 | invalid @ step 13 AUTH_AUDIENCE_MISMATCH | match |
| p-015 | invalid | AUTH_POLICY_ID_MISMATCH | 14 | invalid @ step 14 AUTH_POLICY_ID_MISMATCH | match |

matched 15/15
