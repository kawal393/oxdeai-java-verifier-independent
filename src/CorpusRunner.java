import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Corpus runner. Usage:
 *   CorpusRunner precedence <authorization-precedence-v1.json>
 *   CorpusRunner wire       <authorization-wire-encoding-v1.json>
 *   CorpusRunner authz      <authorization-v1.json>
 *   CorpusRunner canon      <canonicalization-v1.json>
 *
 * Prints one results table per corpus:
 *   case id | verdict | determining code | step | expected | match/mismatch
 * Conformance compares the verdict and the determining code
 * (verification-v1.md section 9.1; authorization-v1.md section 14).
 */
public final class CorpusRunner {

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        Path file = Path.of(args[1]);
        String text = decodeUtf8Strict(Files.readAllBytes(file));
        JVal root = Json.parse(text);
        int rc;
        switch (mode) {
            case "precedence": rc = runPrecedenceLike(root, true); break;
            case "wire":       rc = runPrecedenceLike(root, false); break;
            case "authz":      rc = runAuthz(root); break;
            case "canon":      rc = runCanon(root); break;
            default: throw new IllegalArgumentException("unknown mode " + mode);
        }
        System.exit(rc);
    }

    private static String decodeUtf8Strict(byte[] bytes) throws Exception {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new Exception("input is not valid UTF-8", e);
        }
    }

    // ---------------- options handling ----------------

    private static String jstr(JObj o, String key) {
        if (o == null) return null;
        JVal v = o.get(key);
        return (v instanceof JStr) ? ((JStr) v).value : null;
    }

    private static List<Verifier.KeySet> keySetsFrom(JVal v) {
        List<Verifier.KeySet> out = new ArrayList<>();
        if (!(v instanceof JArr)) return out;
        for (JVal item : ((JArr) v).items) {
            if (!(item instanceof JObj)) continue;
            JObj ko = (JObj) item;
            Verifier.KeySet ks = new Verifier.KeySet();
            ks.issuer = jstr(ko, "issuer");
            JVal keys = ko.get("keys");
            if (keys instanceof JArr) {
                for (JVal kv : ((JArr) keys).items) {
                    if (!(kv instanceof JObj)) continue;
                    JObj ke = (JObj) kv;
                    Verifier.KeyEntry e = new Verifier.KeyEntry();
                    e.kid = jstr(ke, "kid");
                    e.alg = jstr(ke, "alg");
                    String pem = jstr(ke, "public_key");
                    if (pem == null) pem = jstr(ke, "public_key_pem");
                    e.publicKey = (pem == null) ? null : Verifier.parsePublicKeyPem(pem);
                    e.status = jstr(ke, "status");
                    if (ke.get("not_before") instanceof JInt) {
                        e.notBefore = ((JInt) ke.get("not_before")).value.longValueExact();
                    }
                    if (ke.get("not_after") instanceof JInt) {
                        e.notAfter = ((JInt) ke.get("not_after")).value.longValueExact();
                    }
                    ks.keys.add(e);
                }
            }
            out.add(ks);
        }
        return out;
    }

    private static Verifier.Options optionsFrom(JObj o) {
        Verifier.Options opts = new Verifier.Options();
        if (o == null) return opts;
        if (o.get("now") instanceof JInt) opts.now = ((JInt) o.get("now")).value.longValueExact();
        String mode = jstr(o, "mode");
        opts.strict = !"lenient".equals(mode);
        if (o.get("trustedKeySets") instanceof JArr) opts.trustedKeySets = keySetsFrom(o.get("trustedKeySets"));
        opts.expectedIssuer = jstr(o, "expectedIssuer");
        opts.expectedAudience = jstr(o, "expectedAudience");
        opts.expectedPolicyId = jstr(o, "expectedPolicyId");
        if (o.get("trustedAuthorizationAuthorities") instanceof JArr) {
            opts.trustedAuthorities = new ArrayList<>();
            for (JVal item : ((JArr) o.get("trustedAuthorizationAuthorities")).items) {
                if (item instanceof JObj) {
                    JObj p = (JObj) item;
                    opts.trustedAuthorities.add(
                            new Verifier.AuthorityPair(jstr(p, "issuer"), jstr(p, "policyId")));
                }
            }
        }
        if (o.get("consumedAuthIds") instanceof JArr) {
            for (JVal item : ((JArr) o.get("consumedAuthIds")).items) {
                if (item instanceof JStr) opts.consumedAuthIds.add(((JStr) item).value);
            }
        }
        if (o.get("maxFutureIssuedAtSkewSeconds") instanceof JInt) {
            opts.maxFutureIssuedAtSkewSeconds =
                    ((JInt) o.get("maxFutureIssuedAtSkewSeconds")).value.longValueExact();
        }
        return opts;
    }

    /** Shallow-merge vector options over base options; a null value removes the option. */
    private static JObj mergeOptions(JObj base, JObj over) {
        Map<String, JVal> map = new LinkedHashMap<>();
        if (base != null) for (Map.Entry<String, JVal> e : base.entries) map.put(e.getKey(), e.getValue());
        if (over != null) {
            for (Map.Entry<String, JVal> e : over.entries) {
                if (e.getValue() instanceof JNull) map.remove(e.getKey());
                else map.put(e.getKey(), e.getValue());
            }
        }
        JObj out = new JObj();
        for (Map.Entry<String, JVal> e : map.entrySet()) out.entries.add(e);
        return out;
    }

    // ---------------- precedence / wire corpora ----------------

    private static int runPrecedenceLike(JVal root, boolean precedence) throws Exception {
        JObj r = (JObj) root;
        JObj baseOptions = (JObj) r.get("verifier_options");
        JArr vectors = (JArr) r.get("vectors");
        System.out.println("| case id | verdict | determining code | step | expected | match/mismatch |");
        System.out.println("|---|---|---|---|---|---|");
        int matched = 0, total = 0;
        for (JVal vv : vectors.items) {
            JObj v = (JObj) vv;
            total++;
            String id = jstr(v, "id");
            JObj merged = mergeOptions(baseOptions, (JObj) v.get("options"));
            Verifier.Options opts = optionsFrom(merged);
            Verifier.Result res = Verifier.verify(v.get("artifact"), opts, null, null, null);
            String verdict = res.valid ? (precedence ? "valid" : "ok") : "invalid";
            String code = res.valid ? "-" : res.code;
            String step = res.valid ? "-" : Integer.toString(res.step);
            JObj exp = (JObj) v.get("expected");
            String expStatus = jstr(exp, "status");
            boolean ok;
            String expDisplay;
            if (precedence) {
                String expCode = jstr(exp, "determining_code");
                long expStep = ((JInt) exp.get("step")).value.longValueExact();
                expDisplay = expStatus + " @ step " + expStep + " " + expCode;
                ok = verdict.equals(expStatus) && code.equals(expCode)
                        && step.equals(Long.toString(expStep));
            } else {
                JArr codes = (JArr) exp.get("codes");
                String expCode = (codes != null && !codes.items.isEmpty())
                        ? ((JStr) codes.items.get(0)).value : null;
                expDisplay = expStatus + (expCode != null ? " " + expCode : "");
                ok = verdict.equals(expStatus) && (expCode == null || code.equals(expCode));
            }
            if (ok) matched++;
            System.out.println("| " + id + " | " + verdict + " | " + code + " | " + step
                    + " | " + expDisplay + " | " + (ok ? "match" : "MISMATCH") + " |");
            if (!res.diagnostics.isEmpty()) {
                System.out.println("  diagnostics for " + id + ": " + String.join(", ", res.diagnostics));
            }
        }
        System.out.println();
        System.out.println("matched " + matched + "/" + total);
        return matched == total ? 0 : 1;
    }

    // ---------------- authorization-v1 corpus (SG-014: no verifier_options) ----------------

    private static int runAuthz(JVal root) throws Exception {
        JObj r = (JObj) root;
        // Declared verifier inputs for this corpus (it carries no verifier_options):
        //   now = 1712448050 (the value named in the corpus's own case
        //   auth-expiry-wins-over-expires-at description: "now=1712448050");
        //   expectedAudience = "pep-gateway.local" (the enforcement point the
        //   artifacts are addressed to; outcomes are recorded at the PEP);
        //   expectedIssuer / expectedPolicyId: not configured;
        //   trustedKeySets = one key set for issuer "issuer-1" built from the
        //   corpus's top-level "keys" array;
        //   replay input set: empty; maxFutureIssuedAtSkewSeconds = 300 (default).
        System.out.println("declared verifier inputs (SG-014): now=1712448050, "
                + "expectedAudience=pep-gateway.local, expectedIssuer=(none), "
                + "expectedPolicyId=(none), trustedKeySets=[issuer-1 <- corpus \"keys\"], "
                + "consumedAuthIds={}, maxFutureIssuedAtSkewSeconds=300");
        System.out.println();
        Verifier.Options opts = new Verifier.Options();
        opts.now = 1712448050L;
        opts.strict = true;
        opts.expectedAudience = "pep-gateway.local";
        JObj keySetObj = new JObj();
        keySetObj.entries.add(Map.entry("issuer", new JStr("issuer-1")));
        keySetObj.entries.add(Map.entry("keys", r.get("keys")));
        JArr sets = new JArr();
        sets.items.add(keySetObj);
        opts.trustedKeySets = keySetsFrom(sets);

        // expected.error (PEP vocabulary) -> determining verifier code,
        // per authorization-v1.md section 14 correspondence table.
        Map<String, String> codeMap = Map.of(
                "EXPIRED", "AUTH_EXPIRED",
                "UNKNOWN_KID", "AUTH_KID_UNKNOWN",
                "INVALID_SIGNATURE", "AUTH_SIGNATURE_INVALID",
                "STATE_HASH_MISSING", "AUTH_MISSING_FIELD",
                "INTENT_HASH_MISMATCH", "INTENT_HASH_MISMATCH (PEP binding, artifact valid)",
                "STATE_HASH_MISMATCH", "STATE_HASH_MISMATCH (PEP binding, artifact valid)");

        System.out.println("| case id | verdict | determining code | step | expected | match/mismatch |");
        System.out.println("|---|---|---|---|---|---|");
        int matched = 0, total = 0;
        for (JVal vv : ((JArr) r.get("vectors")).items) {
            JObj v = (JObj) vv;
            total++;
            String id = jstr(v, "id");
            String[] binding = new String[1];
            Verifier.Result res = Verifier.verify(v.get("artifact"), opts,
                    v.get("proposed_action"), v.get("state_snapshot"), binding);
            String myCode, myStep;
            if (res.valid) {
                myCode = "-"; myStep = "-";
            } else if (binding[0] != null) {
                myCode = binding[0] + " (PEP binding, artifact valid)"; myStep = "15";
            } else {
                myCode = res.code; myStep = Integer.toString(res.step);
            }
            String verdict = res.valid ? "ALLOW" : "DENY";
            JObj exp = (JObj) v.get("expected");
            String expDecision = jstr(exp, "decision");
            String expError = jstr(exp, "error");
            String expCode = (expError == null) ? "-" : codeMap.getOrDefault(expError, expError);
            String expDisplay = expDecision + (expError == null ? "" : " / " + expError + " -> " + expCode);
            boolean ok = verdict.equals(expDecision) && myCode.equals(expCode);
            if (ok) matched++;
            System.out.println("| " + id + " | " + verdict + " | " + myCode + " | " + myStep
                    + " | " + expDisplay + " | " + (ok ? "match" : "MISMATCH") + " |");
            if (!res.diagnostics.isEmpty()) {
                System.out.println("  diagnostics for " + id + ": " + String.join(", ", res.diagnostics));
            }
        }
        System.out.println();
        System.out.println("matched " + matched + "/" + total);
        return matched == total ? 0 : 1;
    }

    // ---------------- canonicalization corpus ----------------

    private static int runCanon(JVal root) throws Exception {
        JArr cases = (JArr) root;
        System.out.println("| case id | verdict | determining code | step | expected | match/mismatch |");
        System.out.println("|---|---|---|---|---|---|");
        int matched = 0, total = 0;
        for (JVal cv : cases.items) {
            JObj c = (JObj) cv;
            total++;
            String id = jstr(c, "id");
            String expStatus = jstr(c, "status");
            String verdict, code = "-", expDisplay;
            boolean ok;
            try {
                byte[] canon = Canon.canonicalize(c.get("input"));
                String canonStr = new String(canon, StandardCharsets.UTF_8);
                String sha = Verifier.sha256Hex(canon);
                verdict = "ok";
                String expCanon = jstr(c, "expected_canonical_json");
                String expSha = jstr(c, "expected_sha256");
                expDisplay = "ok " + expCanon + " sha256=" + expSha;
                ok = "ok".equals(expStatus) && canonStr.equals(expCanon) && sha.equals(expSha);
                if (!ok && "ok".equals(expStatus)) {
                    expDisplay += " (got " + canonStr + " sha256=" + sha + ")";
                }
            } catch (CanonError e) {
                verdict = "error";
                code = e.code;
                String expErr = jstr(c, "expected_error");
                expDisplay = "error " + expErr;
                ok = "error".equals(expStatus) && e.code.equals(expErr);
            }
            if (ok) matched++;
            System.out.println("| " + id + " | " + verdict + " | " + code + " | - | "
                    + expDisplay + " | " + (ok ? "match" : "MISMATCH") + " |");
        }
        System.out.println();
        System.out.println("matched " + matched + "/" + total);
        return matched == total ? 0 : 1;
    }
}
