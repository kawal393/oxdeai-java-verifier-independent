# canonicalization-v1
# OxDeAI #426 independent Java (JVM) verifier — corpus run
# Baseline: oxdeai/oxdeai@e288167 (inputs verified against INPUT-MANIFEST.txt, all OK)
# Date: 2026-12-02 (Australia/Sydney)
# Command: ./run-corpus.sh canonicalization-v1.json

== canonicalization-v1.json (canon) ==
| case id | verdict | determining code | step | expected | match/mismatch |
|---|---|---|---|---|---|
| v1-object-key-ordering | ok | - | - | ok {"a":2,"b":1} sha256=d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772 | match |
| v2-nested-ordering | ok | - | - | ok {"z":{"a":1,"b":2}} sha256=0560517cc75a67b3c41aaf18da6d75dff0d66b5874f9c38e6f420913f9035b64 | match |
| v3-array-order-preserved | ok | - | - | ok ["b","a"] sha256=02d8bc3008a9bb0dcc4b86d7fd3428ced792355c733c19756bec5a56dc61b2c5 | match |
| v4-unicode-nfc | ok | - | - | ok {"text":"?"} sha256=42d3cbf59fdccced04e5dff14433fb52d34d58e385e9770ffd896ff517d63b92 | match |
| v5-safe-integer | ok | - | - | ok {"value":9007199254740991} sha256=16c63bddb910905c4ee8abf36273baa20dba53020dbaf265da5936013ded185d | match |
| v6-bigint-as-string | ok | - | - | ok {"value":"9007199254740993"} sha256=c061a71507a5574768f5bdbb701f297f2e06f33183d3fae1615561e7c56c1549 | match |
| v7-boolean-null | ok | - | - | ok {"a":true,"b":false,"c":null} sha256=58ea9f23c715c4f8fee078efd41139485403f053775482d58b6f4f454b34ecf0 | match |
| v8-intent-example | ok | - | - | ok {"params":{"amount":"500","currency":"USD"},"tool":"payments.charge","type":"EXECUTE"} sha256=b75c8d1d9952254b2386f4e412f8fd0b8ac7361ddb54e50c22b19ffc1a3c8c2d | match |
| i1-float-rejected | error | FLOAT_NOT_ALLOWED | - | error FLOAT_NOT_ALLOWED | match |
| i3-string-timestamp-rejected | error | INVALID_TIMESTAMP | - | error INVALID_TIMESTAMP | match |
| i4-float-timestamp-rejected | error | INVALID_TIMESTAMP | - | error INVALID_TIMESTAMP | match |

matched 11/11
