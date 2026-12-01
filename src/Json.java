import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Strict JSON text parser (RFC 8259) producing a node tree that preserves
 * number lexemes and duplicate object keys, so that canonicalization-v1
 * rules (FLOAT_NOT_ALLOWED, UNSAFE_INTEGER_NUMBER, DUPLICATE_KEY) can be
 * applied deterministically by the canonicalizer rather than being lost
 * during parsing.
 *
 * A number whose lexeme is a pure integer (-?(0|[1-9][0-9]*)) becomes a
 * JInt; any other numeric lexeme (fraction and/or exponent) becomes a
 * JFloat. Lone surrogates and unescaped control characters are rejected.
 */
abstract class JVal {}

final class JObj extends JVal {
    final List<Map.Entry<String, JVal>> entries = new ArrayList<>();
    boolean duplicateRawKeys = false;

    JVal get(String key) {
        for (Map.Entry<String, JVal> e : entries) {
            if (e.getKey().equals(key)) return e.getValue();
        }
        return null; // Java null means "absent"; JSON null is JNull.INSTANCE
    }

    boolean has(String key) { return get(key) != null; }
}

final class JArr extends JVal {
    final List<JVal> items = new ArrayList<>();
}

final class JStr extends JVal {
    final String value;
    JStr(String v) { value = v; }
}

final class JInt extends JVal {
    static final BigInteger SAFE_MAX = BigInteger.valueOf(9007199254740991L);
    final BigInteger value;
    JInt(BigInteger v) { value = v; }
    boolean safe() { return value.abs().compareTo(SAFE_MAX) <= 0; }
}

final class JFloat extends JVal {
    final String lexeme;
    JFloat(String l) { lexeme = l; }
}

final class JBool extends JVal {
    final boolean value;
    JBool(boolean v) { value = v; }
}

final class JNull extends JVal {
    static final JNull INSTANCE = new JNull();
    private JNull() {}
}

final class JsonParseException extends Exception {
    JsonParseException(String msg) { super(msg); }
}

final class Json {
    private final String text;
    private int pos;

    private Json(String text) { this.text = text; }

    static JVal parse(String text) throws JsonParseException {
        Json p = new Json(text);
        p.skipWs();
        JVal v = p.parseValue();
        p.skipWs();
        if (p.pos != p.text.length()) {
            throw new JsonParseException("trailing content at offset " + p.pos);
        }
        return v;
    }

    private void skipWs() {
        while (pos < text.length()) {
            char c = text.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
            else break;
        }
    }

    private char peek() throws JsonParseException {
        if (pos >= text.length()) throw new JsonParseException("unexpected end of input");
        return text.charAt(pos);
    }

    private JVal parseValue() throws JsonParseException {
        char c = peek();
        switch (c) {
            case '{': return parseObject();
            case '[': return parseArray();
            case '"': return new JStr(parseString());
            case 't': expectLiteral("true"); return new JBool(true);
            case 'f': expectLiteral("false"); return new JBool(false);
            case 'n': expectLiteral("null"); return JNull.INSTANCE;
            default:
                if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
                throw new JsonParseException("unexpected character '" + c + "' at offset " + pos);
        }
    }

    private void expectLiteral(String lit) throws JsonParseException {
        if (!text.startsWith(lit, pos)) {
            throw new JsonParseException("invalid literal at offset " + pos);
        }
        pos += lit.length();
    }

    private JObj parseObject() throws JsonParseException {
        pos++; // {
        JObj obj = new JObj();
        skipWs();
        if (peek() == '}') { pos++; return obj; }
        while (true) {
            skipWs();
            if (peek() != '"') throw new JsonParseException("expected object key at offset " + pos);
            String key = parseString();
            skipWs();
            if (peek() != ':') throw new JsonParseException("expected ':' at offset " + pos);
            pos++;
            skipWs();
            JVal val = parseValue();
            if (obj.has(key)) obj.duplicateRawKeys = true;
            obj.entries.add(Map.entry(key, val));
            skipWs();
            char c = peek();
            if (c == ',') { pos++; continue; }
            if (c == '}') { pos++; return obj; }
            throw new JsonParseException("expected ',' or '}' at offset " + pos);
        }
    }

    private JArr parseArray() throws JsonParseException {
        pos++; // [
        JArr arr = new JArr();
        skipWs();
        if (peek() == ']') { pos++; return arr; }
        while (true) {
            skipWs();
            arr.items.add(parseValue());
            skipWs();
            char c = peek();
            if (c == ',') { pos++; continue; }
            if (c == ']') { pos++; return arr; }
            throw new JsonParseException("expected ',' or ']' at offset " + pos);
        }
    }

    private String parseString() throws JsonParseException {
        pos++; // opening quote
        StringBuilder sb = new StringBuilder();
        while (true) {
            if (pos >= text.length()) throw new JsonParseException("unterminated string");
            char c = text.charAt(pos++);
            if (c == '"') return sb.toString();
            if (c == '\\') {
                if (pos >= text.length()) throw new JsonParseException("unterminated escape");
                char e = text.charAt(pos++);
                switch (e) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'u': {
                        int u = parseHex4();
                        if (u >= 0xD800 && u <= 0xDBFF) {
                            // high surrogate: must be followed by \uDC00-\uDFFF
                            if (pos + 1 < text.length() && text.charAt(pos) == '\\' && text.charAt(pos + 1) == 'u') {
                                pos += 2;
                                int lo = parseHex4();
                                if (lo < 0xDC00 || lo > 0xDFFF) {
                                    throw new JsonParseException("unpaired surrogate in string");
                                }
                                sb.append((char) u).append((char) lo);
                            } else {
                                throw new JsonParseException("unpaired surrogate in string");
                            }
                        } else if (u >= 0xDC00 && u <= 0xDFFF) {
                            throw new JsonParseException("unpaired low surrogate in string");
                        } else {
                            sb.append((char) u);
                        }
                        break;
                    }
                    default:
                        throw new JsonParseException("invalid escape '\\" + e + "'");
                }
            } else if (c < 0x20) {
                throw new JsonParseException("unescaped control character in string");
            } else if (c >= 0xD800 && c <= 0xDFFF) {
                throw new JsonParseException("unpaired surrogate in string");
            } else {
                sb.append(c);
            }
        }
    }

    private int parseHex4() throws JsonParseException {
        if (pos + 4 > text.length()) throw new JsonParseException("truncated \\u escape");
        int v = 0;
        for (int i = 0; i < 4; i++) {
            char c = text.charAt(pos++);
            int d = Character.digit(c, 16);
            if (d < 0) throw new JsonParseException("invalid hex digit in \\u escape");
            v = (v << 4) | d;
        }
        return v;
    }

    private JVal parseNumber() throws JsonParseException {
        int start = pos;
        if (peek() == '-') pos++;
        // integer part: 0 | [1-9][0-9]*
        char c = peek();
        if (c == '0') {
            pos++;
        } else if (c >= '1' && c <= '9') {
            while (pos < text.length() && Character.isDigit(text.charAt(pos))) pos++;
        } else {
            throw new JsonParseException("invalid number at offset " + start);
        }
        boolean isFloat = false;
        if (pos < text.length() && text.charAt(pos) == '.') {
            isFloat = true;
            pos++;
            if (pos >= text.length() || !Character.isDigit(text.charAt(pos))) {
                throw new JsonParseException("invalid fraction at offset " + start);
            }
            while (pos < text.length() && Character.isDigit(text.charAt(pos))) pos++;
        }
        if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
            isFloat = true;
            pos++;
            if (pos < text.length() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) pos++;
            if (pos >= text.length() || !Character.isDigit(text.charAt(pos))) {
                throw new JsonParseException("invalid exponent at offset " + start);
            }
            while (pos < text.length() && Character.isDigit(text.charAt(pos))) pos++;
        }
        String lexeme = text.substring(start, pos);
        if (isFloat) return new JFloat(lexeme);
        return new JInt(new BigInteger(lexeme));
    }
}
