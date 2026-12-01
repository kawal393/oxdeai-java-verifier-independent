import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * canonicalization-v1, implemented from docs/spec/core/canonicalization-v1.md only.
 *
 * Rules applied (spec section 6):
 *  - strings NFC-normalized, emitted as JSON strings with minimal escaping
 *    (only '"', '\\' and control characters < 0x20 are escaped; other
 *    characters, including non-ASCII, are emitted raw as UTF-8);
 *  - object keys NFC-normalized, duplicates after normalization rejected
 *    (DUPLICATE_KEY), sorted by byte-wise UTF-8 order;
 *  - arrays preserve order;
 *  - JSON numbers: only integers in [-2^53+1, 2^53-1]; floats rejected
 *    (FLOAT_NOT_ALLOWED), unsafe integers as numbers rejected
 *    (UNSAFE_INTEGER_NUMBER);
 *  - a key exactly "ts" must have a safe-integer value, else
 *    INVALID_TIMESTAMP (this check precedes the generic float rule for
 *    that entry, per spec section 7.1);
 *  - output minified, UTF-8, no BOM.
 */
final class CanonError extends Exception {
    final String code;
    CanonError(String code) { super(code); this.code = code; }
}

final class Canon {
    static byte[] canonicalize(JVal v) throws CanonError {
        StringBuilder sb = new StringBuilder();
        write(v, sb);
        CharsetEncoder enc = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            ByteBuffer bb = enc.encode(CharBuffer.wrap(sb.toString()));
            byte[] out = new byte[bb.remaining()];
            bb.get(out);
            return out;
        } catch (CharacterCodingException e) {
            throw new CanonError("UNSUPPORTED_TYPE");
        }
    }

    private static void write(JVal v, StringBuilder sb) throws CanonError {
        if (v instanceof JObj) {
            writeObject((JObj) v, sb);
        } else if (v instanceof JArr) {
            sb.append('[');
            boolean first = true;
            for (JVal item : ((JArr) v).items) {
                if (!first) sb.append(',');
                first = false;
                write(item, sb);
            }
            sb.append(']');
        } else if (v instanceof JStr) {
            writeString(((JStr) v).value, sb);
        } else if (v instanceof JInt) {
            JInt n = (JInt) v;
            if (!n.safe()) throw new CanonError("UNSAFE_INTEGER_NUMBER");
            sb.append(n.value.toString());
        } else if (v instanceof JFloat) {
            throw new CanonError("FLOAT_NOT_ALLOWED");
        } else if (v instanceof JBool) {
            sb.append(((JBool) v).value ? "true" : "false");
        } else if (v instanceof JNull) {
            sb.append("null");
        } else {
            throw new CanonError("UNSUPPORTED_TYPE");
        }
    }

    private static void writeObject(JObj obj, StringBuilder sb) throws CanonError {
        // NFC-normalize keys; reject duplicates after normalization (and raw duplicates).
        List<Map.Entry<String, JVal>> norm = new ArrayList<>();
        for (Map.Entry<String, JVal> e : obj.entries) {
            String nk = Normalizer.normalize(e.getKey(), Normalizer.Form.NFC);
            for (Map.Entry<String, JVal> existing : norm) {
                if (existing.getKey().equals(nk)) throw new CanonError("DUPLICATE_KEY");
            }
            norm.add(Map.entry(nk, e.getValue()));
        }
        norm.sort(Comparator.comparing(
                (Map.Entry<String, JVal> e) -> e.getKey().getBytes(StandardCharsets.UTF_8),
                Canon::compareBytes));
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, JVal> e : norm) {
            if (!first) sb.append(',');
            first = false;
            writeString(e.getKey(), sb);
            sb.append(':');
            if (e.getKey().equals("ts")) {
                JVal val = e.getValue();
                if (!(val instanceof JInt) || !((JInt) val).safe()) {
                    throw new CanonError("INVALID_TIMESTAMP");
                }
            }
            write(e.getValue(), sb);
        }
        sb.append('}');
    }

    private static int compareBytes(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int x = a[i] & 0xFF, y = b[i] & 0xFF;
            if (x != y) return Integer.compare(x, y);
        }
        return Integer.compare(a.length, b.length);
    }

    private static void writeString(String s, StringBuilder sb) {
        String n = Normalizer.normalize(s, Normalizer.Form.NFC);
        sb.append('"');
        for (int i = 0; i < n.length(); i++) {
            char c = n.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\t': sb.append("\\t"); break;
                case '\n': sb.append("\\n"); break;
                case '\f': sb.append("\\f"); break;
                case '\r': sb.append("\\r"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }
}
