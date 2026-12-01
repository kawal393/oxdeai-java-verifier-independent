# authorization-wire-encoding-v1
# OxDeAI #426 independent Java (JVM) verifier — corpus run
# Baseline: oxdeai/oxdeai@e288167 (inputs verified against INPUT-MANIFEST.txt, all OK)
# Date: 2026-12-02 (Australia/Sydney)
# Command: ./run-corpus.sh authorization-wire-encoding-v1.json

== authorization-wire-encoding-v1.json (wire) ==
| case id | verdict | determining code | step | expected | match/mismatch |
|---|---|---|---|---|---|
| w-001 | ok | - | - | ok | match |
| w-003 | ok | - | - | ok | match |
| w-002a | ok | - | - | ok | match |
| w-002b | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid AUTH_SIGNATURE_INVALID | match |
| w-002c | invalid | AUTH_ALG_UNSUPPORTED | 5 | invalid AUTH_ALG_UNSUPPORTED | match |
| w-006 | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid AUTH_SIGNATURE_INVALID | match |
| w-007 | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid AUTH_SIGNATURE_INVALID | match |
| w-008a | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid AUTH_SIGNATURE_INVALID | match |
| w-008b | invalid | AUTH_SIGNATURE_INVALID | 10 | invalid AUTH_SIGNATURE_INVALID | match |
| w-009 | invalid | AUTH_ALG_UNSUPPORTED | 5 | invalid AUTH_ALG_UNSUPPORTED | match |

matched 10/10
