import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * AuthorizationV1 verification, implementing the 16-step reference sequence
 * of docs/spec/verification/verification-v1.md section 5, with field,
 * encoding and expiry rules from docs/spec/artifacts/authorization-v1.md
 * sections 5, 6 and 13, key resolution from SPEC.md section 11, and the
 * determining-code rule of verification-v1.md section 9.1 (first failing
 * step, in step order). Verification only: no issuing, no gateway, no
 * network, no persistence. Replay is evaluated against an injected input
 * set of already-consumed auth_ids (step 16); nothing is consumed here.
 */
final class Verifier {

    // ---------- configuration ----------
    static final class KeyEntry {
        String kid;
        String alg;
        PublicKey publicKey;      // null if undecodable
        String status;            // nullable
        Long notBefore;           // nullable
        Long notAfter;            // nullable
    }

    static final class KeySet {
        String issuer;
        final List<KeyEntry> keys = new ArrayList<>();
    }

    static final class AuthorityPair {
        final String issuer, policyId;
        AuthorityPair(String i, String p) { issuer = i; policyId = p; }
    }

    static final class Options {
        Long now;                                   // required
        boolean strict = true;
        List<KeySet> trustedKeySets;                // required in strict mode
        String expectedIssuer;                      // nullable
        String expectedAudience;                    // nullable
        String expectedPolicyId;                    // nullable
        List<AuthorityPair> trustedAuthorities;     // nullable = not configured
        Set<String> consumedAuthIds = new HashSet<>();
        long maxFutureIssuedAtSkewSeconds = 300;
    }

    static final class ConfigError extends Exception {
        ConfigError(String m) { super(m); }
    }

    static final class Result {
        boolean valid;
        int step = -1;                 // determining step for invalid results
        String code;                   // determining code for invalid results
        final List<String> diagnostics = new ArrayList<>();
    }

    // ---------- field sets (authorization-v1.md section 5, "Signed field set") ----------
    private static final Set<String> CLOSED_FIELDS = Set.of(
            "auth_id", "issuer", "audience", "decision", "intent_hash", "state_hash",
            "policy_id", "issued_at", "expiry", "expires_at", "alg", "kid", "signature",
            "version", "nonce", "capability",
            "authorization_id", "policy_version", "state_snapshot_hash", "engine_signature");
    private static final Set<String> SIGNED_FIELDS = Set.of(
            "auth_id", "issuer", "audience", "decision", "intent_hash", "state_hash",
            "policy_id", "issued_at", "expiry", "expires_at", "alg", "kid",
            "version", "nonce", "capability");
    private static final Set<String> NESTED_SIG_FIELDS = Set.of("alg", "kid", "sig");
    private static final String DOMAIN_PREFIX = "OXDEAI_AUTH_V1\n";

    private static Result fail(Result r, int step, String code) {
        r.valid = false;
        r.step = step;
        r.code = code;
        return r;
    }

    private static String str(JObj o, String key) {
        JVal v = o.get(key);
        return (v instanceof JStr) ? ((JStr) v).value : null;
    }

    /**
     * Verify an AuthorizationV1 artifact.
     *
     * @param artifact       parsed artifact value
     * @param opts           verifier configuration (explicit injected inputs)
     * @param proposedAction optional action for the step-15 boundary binding
     *                       (enforcement-point runs only); null skips binding
     * @param stateSnapshot  optional state snapshot for the step-15 binding
     * @param bindingCode    receives the PEP binding code when binding fails
     */
    static Result verify(JVal artifact, Options opts, JVal proposedAction,
                         JVal stateSnapshot, String[] bindingCode) throws ConfigError {
        Result r = new Result();
        // Preconditions (configuration errors: no determining code).
        if (opts.now == null) throw new ConfigError("trusted 'now' not supplied");
        if (opts.strict && opts.trustedKeySets == null) {
            throw new ConfigError("trustedKeySets absent in strict mode");
        }
        long now = opts.now;

        // Step 1 - Parse: the artifact is a JSON object.
        if (!(artifact instanceof JObj)) return fail(r, 1, "AUTH_MISSING_FIELD");
        JObj a = (JObj) artifact;
        if (a.duplicateRawKeys) return fail(r, 1, "AUTH_MISSING_FIELD");

        // Step 2 - Field integrity: closed field set, required fields and types,
        // except expiry fields (resolved at step 5).
        for (Map.Entry<String, JVal> e : a.entries) {
            if (!CLOSED_FIELDS.contains(e.getKey())) return fail(r, 2, "AUTH_SIGNATURE_INVALID");
        }
        JVal sigVal = a.get("signature");
        if (sigVal instanceof JObj) {
            for (Map.Entry<String, JVal> e : ((JObj) sigVal).entries) {
                if (!NESTED_SIG_FIELDS.contains(e.getKey())) return fail(r, 2, "AUTH_SIGNATURE_INVALID");
            }
        }
        for (String f : new String[]{"auth_id", "issuer", "audience", "decision",
                "intent_hash", "state_hash", "policy_id"}) {
            if (!(a.get(f) instanceof JStr)) return fail(r, 2, "AUTH_MISSING_FIELD");
        }
        if (!(a.get("issued_at") instanceof JInt) || !((JInt) a.get("issued_at")).safe()) {
            return fail(r, 2, "AUTH_MISSING_FIELD");
        }
        if (sigVal == null || (!(sigVal instanceof JStr) && !(sigVal instanceof JObj))) {
            return fail(r, 2, "AUTH_MISSING_FIELD");
        }
        // authorization_id (unsigned legacy) MUST equal auth_id.
        JVal authzId = a.get("authorization_id");
        if (authzId != null) {
            if (!(authzId instanceof JStr) || !((JStr) authzId).value.equals(str(a, "auth_id"))) {
                return fail(r, 2, "AUTH_SIGNATURE_INVALID");
            }
        }
        // Legacy engine fields, when present, MUST be strings.
        for (String f : new String[]{"policy_version", "state_snapshot_hash", "engine_signature"}) {
            JVal v = a.get(f);
            if (v != null && !(v instanceof JStr)) return fail(r, 2, "AUTH_SIGNATURE_INVALID");
        }
        // Optional signed fields with spec-defined string type.
        for (String f : new String[]{"version", "nonce"}) {
            JVal v = a.get(f);
            if (v != null && !(v instanceof JStr)) return fail(r, 2, "AUTH_MISSING_FIELD");
        }

        String authId = str(a, "auth_id");
        String issuer = str(a, "issuer");
        String audience = str(a, "audience");
        String policyId = str(a, "policy_id");
        long issuedAt = ((JInt) a.get("issued_at")).value.longValueExact();

        // Step 3 - auth_id is Unicode NFC-normalized.
        if (!Normalizer.isNormalized(authId, Normalizer.Form.NFC)) {
            return fail(r, 3, "AUTH_ID_NONCANONICAL");
        }

        // Step 4 - decision equals "ALLOW".
        if (!"ALLOW".equals(str(a, "decision"))) return fail(r, 4, "AUTH_DECISION_INVALID");

        // Step 5 - Wire encoding and algorithm; effective expiry resolution.
        boolean nested = sigVal instanceof JObj;
        JObj sigObj = nested ? (JObj) sigVal : null;
        String topAlg = a.has("alg") ? str(a, "alg") : null;
        String topKid = a.has("kid") ? str(a, "kid") : null;
        boolean topAlgPresent = a.has("alg");
        boolean topKidPresent = a.has("kid");
        String effAlg, effKid, sigString;
        String nestedAlg = null, nestedKid = null;
        if (nested) {
            String nAlg = str(sigObj, "alg");
            String nKid = str(sigObj, "kid");
            String nSig = str(sigObj, "sig");
            nestedAlg = nAlg; nestedKid = nKid;
            if (topAlgPresent || topKidPresent) {
                // Ambiguity rule: both top-level values MUST be present and
                // MUST equal signature.alg / signature.kid exactly.
                if (!topAlgPresent || !topKidPresent
                        || topAlg == null || topKid == null
                        || nAlg == null || nKid == null
                        || !topAlg.equals(nAlg) || !topKid.equals(nKid)) {
                    return fail(r, 5, "AUTH_ALG_UNSUPPORTED");
                }
                effAlg = topAlg; effKid = topKid;
            } else {
                if (nAlg == null || nKid == null) return fail(r, 5, "AUTH_MISSING_FIELD");
                effAlg = nAlg; effKid = nKid;
            }
            if (nSig == null) return fail(r, 5, "AUTH_MISSING_FIELD");
            sigString = nSig;
        } else {
            if (!topAlgPresent || !topKidPresent || topAlg == null || topKid == null) {
                return fail(r, 5, "AUTH_MISSING_FIELD");
            }
            effAlg = topAlg; effKid = topKid;
            sigString = ((JStr) sigVal).value;
        }
        final boolean encodingA;
        if ("Ed25519".equals(effAlg)) {
            encodingA = true;
        } else if ("ed25519".equals(effAlg)) {
            encodingA = false;
            if (!nested) return fail(r, 5, "AUTH_ALG_UNSUPPORTED"); // Encoding B requires nested
        } else {
            return fail(r, 5, "AUTH_ALG_UNSUPPORTED");
        }
        // Expiry field resolution (authorization-v1.md section 5).
        JVal expiryV = a.get("expiry");
        JVal expiresAtV = a.get("expires_at");
        if (expiryV != null && (!(expiryV instanceof JInt) || !((JInt) expiryV).safe())) {
            return fail(r, 5, "AUTH_MISSING_FIELD");
        }
        if (expiresAtV != null && (!(expiresAtV instanceof JInt) || !((JInt) expiresAtV).safe())) {
            return fail(r, 5, "AUTH_MISSING_FIELD");
        }
        if (expiryV == null && expiresAtV == null) return fail(r, 5, "AUTH_MISSING_FIELD");
        long effectiveExpiry;
        if (!nested) {
            // Flat: preimage signs expiry only; expires_at is an unsigned alias.
            if (expiryV == null) return fail(r, 5, "AUTH_MISSING_FIELD");
            effectiveExpiry = ((JInt) expiryV).value.longValueExact();
            if (expiresAtV != null
                    && ((JInt) expiresAtV).value.longValueExact() != effectiveExpiry) {
                return fail(r, 5, "AUTH_SIGNATURE_INVALID");
            }
        } else {
            // Nested: both fields are signed when present; expiry takes precedence.
            if (expiryV != null) {
                effectiveExpiry = ((JInt) expiryV).value.longValueExact();
                if (expiresAtV != null
                        && ((JInt) expiresAtV).value.longValueExact() != effectiveExpiry) {
                    // Both values are signature-covered, so the unsigned-alias
                    // contradiction of rule 5 does not arise; recorded as a
                    // diagnostic (see SPEC-GAPS SG-013).
                    r.diagnostics.add("AUTH_SIGNATURE_INVALID");
                }
            } else {
                effectiveExpiry = ((JInt) expiresAtV).value.longValueExact();
            }
        }

        // Step 6 - Expected issuer, when configured.
        if (opts.expectedIssuer != null && !opts.expectedIssuer.equals(issuer)) {
            return fail(r, 6, "AUTH_ISSUER_MISMATCH");
        }

        // Step 7 - Issuer authority pairs, when configured.
        if (opts.trustedAuthorities != null) {
            boolean ok = false;
            for (AuthorityPair p : opts.trustedAuthorities) {
                if (p.issuer.equals(issuer) && p.policyId.equals(policyId)) { ok = true; break; }
            }
            if (!ok) return fail(r, 7, "AUTH_ISSUER_POLICY_NOT_AUTHORIZED");
        }

        // Step 8 - Key resolution, only within the artifact issuer's key sets.
        // Key lookup uses the canonical key algorithm "Ed25519" regardless of
        // the wire alg identifier (authorization-v1.md section 8).
        KeyEntry key = null;
        if (opts.trustedKeySets != null) {
            for (KeySet ks : opts.trustedKeySets) {
                if (!ks.issuer.equals(issuer)) continue;
                for (KeyEntry ke : ks.keys) {
                    if (ke.kid.equals(effKid) && "Ed25519".equals(ke.alg)) {
                        if (key != null) return fail(r, 8, "AUTH_KID_UNKNOWN"); // ambiguous
                        key = ke;
                    }
                }
            }
        }
        if (key == null || key.publicKey == null) return fail(r, 8, "AUTH_KID_UNKNOWN");

        // Step 9 - Key validity at the verification time.
        if (key.status != null && !"active".equals(key.status)) {
            return fail(r, 9, "AUTH_KEY_INACTIVE");
        }
        if (key.notBefore != null && now < key.notBefore) return fail(r, 9, "AUTH_KEY_INACTIVE");
        if (key.notAfter != null && now > key.notAfter) return fail(r, 9, "AUTH_KEY_INACTIVE");

        // Step 10 - Signature over the reconstructed preimage.
        byte[] preimage;
        try {
            preimage = buildPreimage(a, nested, encodingA, nestedAlg, nestedKid);
        } catch (CanonError e) {
            return fail(r, 10, "AUTH_SIGNATURE_INVALID");
        }
        byte[] sigBytes;
        try {
            sigBytes = encodingA ? decodeBase64Canonical(sigString) : decodeBase64UrlCanonical(sigString);
        } catch (IllegalArgumentException e) {
            return fail(r, 10, "AUTH_SIGNATURE_INVALID");
        }
        if (sigBytes.length != 64) return fail(r, 10, "AUTH_SIGNATURE_INVALID");
        boolean sigOk;
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key.publicKey);
            s.update(preimage);
            sigOk = s.verify(sigBytes);
        } catch (Exception e) {
            sigOk = false;
        }
        if (!sigOk) return fail(r, 10, "AUTH_SIGNATURE_INVALID");

        // Step 11 - Expiry: valid iff now < effectiveExpiry (strict zero tolerance).
        if (!(now < effectiveExpiry)) return fail(r, 11, "AUTH_EXPIRED");

        // Step 12 - issued_at future-plausibility against trusted now only.
        if (issuedAt > now + opts.maxFutureIssuedAtSkewSeconds) {
            return fail(r, 12, "AUTH_ISSUED_AT_IMPLAUSIBLE");
        }

        // Step 13 - Audience.
        if (opts.expectedAudience != null && !opts.expectedAudience.equals(audience)) {
            return fail(r, 13, "AUTH_AUDIENCE_MISMATCH");
        }

        // Step 14 - Policy, when expectedPolicyId is configured.
        if (opts.expectedPolicyId != null && !opts.expectedPolicyId.equals(policyId)) {
            return fail(r, 14, "AUTH_POLICY_ID_MISMATCH");
        }

        // Step 15 - Boundary binding (enforcement-point runs only).
        if (proposedAction != null) {
            String h = sha256Hex(canonOrNull(proposedAction));
            if (h == null || !h.equals(str(a, "intent_hash"))) {
                r.valid = false; r.step = 15;
                if (bindingCode != null) bindingCode[0] = "INTENT_HASH_MISMATCH";
                return r;
            }
        }
        if (stateSnapshot != null) {
            String h = sha256Hex(canonOrNull(stateSnapshot));
            if (h == null || !h.equals(str(a, "state_hash"))) {
                r.valid = false; r.step = 15;
                if (bindingCode != null) bindingCode[0] = "STATE_HASH_MISMATCH";
                return r;
            }
        }

        // Step 16 - Replay: auth_id not already consumed (input set).
        if (opts.consumedAuthIds.contains(authId)) return fail(r, 16, "AUTH_REPLAY");

        r.valid = true;
        return r;
    }

    private static byte[] canonOrNull(JVal v) {
        try {
            return Canon.canonicalize(v);
        } catch (CanonError e) {
            return null;
        }
    }

    static String sha256Hex(byte[] bytes) {
        if (bytes == null) return null;
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Reconstruct the signing preimage per authorization-v1.md section 5
     * ("Signing preimage"): signed fields present in the artifact, excluding
     * the signature bytes; nested signatures include signature:{alg,kid}
     * only when top-level alg/kid are not both present; in the flat encoding
     * expires_at is unsigned and excluded. Encoding A prepends the domain
     * prefix "OXDEAI_AUTH_V1\n".
     */
    private static byte[] buildPreimage(JObj a, boolean nested, boolean encodingA,
                                        String nestedAlg, String nestedKid) throws CanonError {
        JObj payload = new JObj();
        for (Map.Entry<String, JVal> e : a.entries) {
            String k = e.getKey();
            if (k.equals("signature")) continue;
            if (!SIGNED_FIELDS.contains(k)) continue; // unsigned legacy fields excluded
            if (!nested && k.equals("expires_at")) continue; // unsigned alias in flat encoding
            payload.entries.add(Map.entry(k, e.getValue()));
        }
        if (nested && !(a.has("alg") && a.has("kid"))) {
            JObj sigPart = new JObj();
            sigPart.entries.add(Map.entry("alg", new JStr(nestedAlg)));
            sigPart.entries.add(Map.entry("kid", new JStr(nestedKid)));
            payload.entries.add(Map.entry("signature", sigPart));
        }
        byte[] canon = Canon.canonicalize(payload);
        if (!encodingA) return canon;
        byte[] prefix = DOMAIN_PREFIX.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[prefix.length + canon.length];
        System.arraycopy(prefix, 0, out, 0, prefix.length);
        System.arraycopy(canon, 0, out, prefix.length, canon.length);
        return out;
    }

    private static byte[] decodeBase64Canonical(String s) {
        byte[] b = Base64.getDecoder().decode(s);
        if (!Base64.getEncoder().encodeToString(b).equals(s)) {
            throw new IllegalArgumentException("non-canonical base64");
        }
        return b;
    }

    private static byte[] decodeBase64UrlCanonical(String s) {
        byte[] b = Base64.getUrlDecoder().decode(s);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(b).equals(s)) {
            throw new IllegalArgumentException("non-canonical base64url");
        }
        return b;
    }

    static PublicKey parsePublicKeyPem(String pem) {
        try {
            String b64 = pem.replaceAll("-----BEGIN [^-]+-----", "")
                    .replaceAll("-----END [^-]+-----", "")
                    .replaceAll("\\s", "");
            byte[] der = Base64.getDecoder().decode(b64);
            return KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            return null;
        }
    }
}
