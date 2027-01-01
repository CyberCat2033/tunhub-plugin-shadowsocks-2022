// Freestanding ABI v1. The host projects only flat, ASCII public options,
// a percent-encoded public URI, or hex entropy. It owns all credentials,
// escaping of the final share link, field defaults and enum/range checks.
typedef unsigned long long u64;
typedef unsigned int u32;
static char input[65537], output[2048];
static char *cur;
static u32 used;

int tunhub_abi_version(void) { return 1; }
char *tunhub_alloc(u32 n) { return n < sizeof(input) ? input : 0; }

static int equal(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static int digit(char c) { return c >= '0' && c <= '9'; }
static int alpha(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
static int hex(char c) {
    if (digit(c)) return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void put(const char *s) {
    while (*s && used < sizeof(output)) output[used++] = *s++;
}
static u64 finish(int ok) {
    if (ok) put("}}");
    if (!ok || used == sizeof(output)) {
        used = 0;
        put("{\"ok\":false,\"code\":\"invalid_input\"}");
    }
    return ((u64)(u32)output << 32) | used;
}

static void space(void) {
    while (*cur == ' ' || *cur == '\t' || *cur == '\n' || *cur == '\r') ++cur;
}
static int take(char c) {
    space();
    if (*cur != c) return 0;
    ++cur;
    return 1;
}

// Decode in place. All accepted public strings are printable ASCII.
static char *string(void) {
    if (!take('"')) return 0;
    char *start = cur, *dst = cur;
    while (*cur != '"') {
        int c = *cur;
        if (c == '\\') {
            c = *++cur;
            if (c == 'u') {
                c = 0;
                for (int i = 0; i < 4; ++i) {
                    int h = hex(*++cur);
                    if (h < 0) return 0;
                    c = c * 16 + h;
                }
            } else if (c != '/' && c != '"' && c != '\\') return 0;
        }
        if (c < 32 || c > 126) return 0;
        *dst++ = (char)c;
        ++cur;
    }
    ++cur;
    *dst = 0;
    return start;
}

typedef struct { char *key, *value; } Field;
static Field fields[16];
static unsigned count;
static Field *find(const char *key) {
    for (unsigned i = 0; i < count; ++i)
        if (equal(fields[i].key, key)) return &fields[i];
    return 0;
}
static const char *get(const char *key) {
    Field *f = find(key);
    return f ? f->value : 0;
}

static int payload(void) {
    if (!take('{')) return 0;
    if (take('}')) return 1;
    do {
        char *key = string(), *value = 0;
        if (!key || !*key || find(key) || count == 16 || !take(':')) return 0;
        space();
        if (*cur == '"') {
            if (!(value = string())) return 0;
        } else if (digit(*cur)) {
            if (*cur++ != '0') while (digit(*cur)) ++cur;
        } else {
            const char *lit = *cur == 't' ? "true" : *cur == 'f' ? "false" : "null";
            while (*lit) if (*cur++ != *lit++) return 0;
        }
        fields[count++] = (Field){key, value};
    } while (take(','));
    return take('}');
}

static const char *request(void) {
    const char *hook = 0, *protocol = 0;
    int seen = 0;
    if (!take('{')) return 0;
    do {
        char *key = string();
        if (!key || !take(':')) return 0;
        if (equal(key, "hook") && !hook) {
            if (!(hook = string())) return 0;
        } else if (equal(key, "protocol") && !protocol) {
            if (!(protocol = string())) return 0;
        } else if (equal(key, "payload") && !seen) {
            if (!payload()) return 0;
            seen = 1;
        } else return 0;
    } while (take(','));
    if (!take('}') || !seen || !equal(protocol, DRIVER)) return 0;
    space();
    return *cur ? 0 : hook;
}

static int dns(const char *s) {
    unsigned n = 0, label = 0, dots = 0, letters = 0;
    for (; s[n]; ++n) {
        char c = s[n];
        if (n >= 253) return 0;
        if (c == '.') {
            if (!label || s[n-1] == '-') return 0;
            label = letters = 0;
            ++dots;
        } else {
            if (!alpha(c) && !digit(c) && !(label && c == '-')) return 0;
            letters += alpha(c);
            if (++label > 63) return 0;
        }
    }
    return dots && label && letters && s[n-1] != '-';
}

#ifdef MIERU
// Accept the server's standard Base64-encoded TrafficPattern protobuf.
// The native core is responsible for decoding and validating its fields.
static int pattern(const char *s) {
    unsigned n = 0, pad = 0;
    for (; s && s[n]; ++n) {
        char c = s[n];
        if (n >= 1024) return 0;
        if (c == '=') { if (++pad > 2) return 0; }
        else if (pad || (!alpha(c) && !digit(c) && c != '+' && c != '/')) return 0;
    }
    return n && n % 4 == 0;
}
#endif

static int transform(void) {
    const char *endpoint = get("endpoint");
    if (!endpoint || !*endpoint) return 0;
#if defined(ANYTLS) || defined(TROJAN) || defined(HYSTERIA2)
    const char *sni = get("sni");
    if (sni && *sni) return dns(sni);
    if (dns(endpoint)) {
        put("\"sni\":\""); put(endpoint); put("\"");
    }
#elif defined(MIERU)
    if (find("traffic-pattern") && !pattern(get("traffic-pattern"))) return 0;
    if (find("transport") && !equal(get("transport"), "TCP")) return 0;
    put("\"transport\":\"TCP\"");
#elif defined(SHADOWSOCKS_2022)
    const char *cipher = get("cipher");
    return equal(cipher, "2022-blake3-aes-128-gcm") ||
           equal(cipher, "2022-blake3-aes-256-gcm") ||
           equal(cipher, "2022-blake3-chacha20-poly1305") ||
           equal(cipher, "2022-blake3-chacha8-poly1305");
#endif
    return 1;
}

static int generate(void) {
    char *seed = find("entropy") ? find("entropy")->value : 0;
    if (!seed || count != 1) return 0;
    for (int i = 0; i < 64; ++i) if (hex(seed[i]) < 0) return 0;
    if (seed[64]) return 0;
    put("\"password\":\"");
#if defined(SHADOWSOCKS_2022)
    // ABI v1 supplies no selected cipher. Generate for 32-byte methods only.
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned bits = 0, word = 0;
    for (int i = 0; i < 64; ++i) {
        word = word * 16 + hex(seed[i]);
        bits += 4;
        if (bits >= 6) {
            bits -= 6;
            output[used++] = alphabet[(word >> bits) & 63];
        }
    }
    output[used++] = alphabet[(word << (6 - bits)) & 63];
    put("=");
#elif defined(MIERU) || defined(HYSTERIA2)
    // Disjoint entropy for each field. No credential is derived from another.
    for (int i = 0; i < 32; ++i) output[used++] = seed[i];
#ifdef MIERU
    put("\",\"username\":\"");
#else
    put("\",\"obfs-password\":\"");
#endif
    put(seed + 32);
#else
    put(seed);
#endif
    put("\"");
    return 1;
}

static int decimal(const char *s) {
    if (!*s || (s[0] == '0' && s[1])) return -1;
    int n = 0;
    while (*s) {
        if (!digit(*s) || n > 10000) return -1;
        n = n * 10 + *s++ - '0';
    }
    return n;
}

// The Dart host has already parsed and checked the IP or DNS destination.
// Only return an authority after excluding userinfo, paths and metacharacters.
static int port(const char *s) {
    if (!s || !*s) return 0;
    const char *p = s;
    if (*p == '[') {
        int colon = 0;
        for (++p; *p != ']'; ++p) {
            if (*p == ':') colon = 1;
            else if (*p != '.' && hex(*p) < 0) return 0;
        }
        if (!colon) return 0;
        ++p;
    } else {
        while (alpha(*p) || digit(*p) || *p == '-' || *p == '.') ++p;
    }
    if (p == s || p-s > 253 || *p != ':') return 0;
    int n = decimal(p+1);
    return n > 0 && n <= 65535 ? n : 0;
}

static int build(void) {
    const char *hp = get("hostPort");
    if (!port(hp)) return 0;
    put("\"uri\":\"" SCHEME); put(hp); put("\"");
    return 1;
}

// The host reconstructs the public query using *field* names. All public
// options except Base64 use URI-unreserved characters. Never echo other
// options, credentials, the fragment or the destination.
enum { Text, Number, Boolean, Port, Pattern };
static const struct { const char *key; int type; } options[] = {
#if defined(MIERU)
    {"externalPort", Port}, {"transport", Text}, {"multiplexing", Text},
    {"handshake-mode", Text}, {"traffic-pattern", Pattern}, {"udp", Boolean},
#elif defined(SHADOWSOCKS_2022)
    {"cipher", Text}, {"udp", Boolean}, {"udp-over-tcp", Boolean},
#elif defined(HYSTERIA2)
    {"sni", Text}, {"obfs", Text}, {"alpn", Text}, {"up", Number}, {"down", Number},
#else
    {"sni", Text}, {"client-fingerprint", Text}, {"udp", Boolean},
#ifdef ANYTLS
    {"idle-session-check-interval", Number}, {"idle-session-timeout", Number},
    {"min-idle-session", Number},
#endif
#endif
};

static int parse(void) {
    Field *field = find("uri");
    if (!field || !field->value || count != 1) return 0;
    char *hp = field->value;
    for (const char *s = SCHEME; *s; ++s) if (*hp++ != *s) return 0;
    char *q = hp;
    while (*q && *q != '?') ++q;
    if (*q) *q++ = 0;
    int bound = port(hp);
    if (!bound) return 0;
    unsigned seen = 0, emitted = 0;
    while (*q) {
        char *key = q;
        while (*q && *q != '=') ++q;
        if (!*q) return 0;
        *q++ = 0;
        unsigned i = 0;
        while (i < sizeof(options)/sizeof(options[0]) && !equal(key, options[i].key)) ++i;
        if (i == sizeof(options)/sizeof(options[0]) || (seen & (1u << i))) return 0;
        seen |= 1u << i;
        char *v = q;
        int type = options[i].type;
#ifdef MIERU
        if (type == Pattern) {
            // Dart re-encodes + / = as %2B %2F %3D in the projected URI.
            char *dst = q;
            while (*q && *q != '&') {
                if (*q == '%') {
                    if (hex(q[1]) < 0 || hex(q[2]) < 0) return 0;
                    int c = hex(q[1])*16 + hex(q[2]);
                    if (c != '+' && c != '/' && c != '=') return 0;
                    *dst++ = (char)c;
                    q += 3;
                } else *dst++ = *q++;
            }
            if (*q && !*++q) return 0;
            *dst = 0;
            if (!pattern(v)) return 0;
        } else
#endif
        {
            while (*q && *q != '&') {
                if (!alpha(*q) && !digit(*q) && *q != '_' && *q != '-' && *q != '.') return 0;
                ++q;
            }
            if (q == v || q-v > 253) return 0;
            if (*q) { *q++ = 0; if (!*q) return 0; }
        }
        if (type == Port) {
            if (decimal(v) != bound) return 0;
            continue;
        }
        if (type == Number && decimal(v) < 0) return 0;
        if (type == Boolean && !equal(v,"true") && !equal(v,"false")) return 0;
        if (equal(key, "sni") && !dns(v)) return 0;
        if (emitted++) put(",");
        put("\""); put(key); put("\":");
        if (type == Text || type == Pattern) put("\"");
        put(v);
        if (type == Text || type == Pattern) put("\"");
    }
    return 1;
}

u64 tunhub_call(char *p, u32 n) {
    if (p != input || n >= sizeof(input)) return 0;
    // The projected requests are well under 4 KiB. Bound scanning independently
    // of the ABI allocation limit so bad inputs stay inside the Dart fuel budget.
    if (!n || n > 4096) return finish(0);
    for (u32 i = 0; i < n; ++i) if (!p[i]) return finish(0);
    p[n] = 0;
    cur = p;
    used = count = 0;
    const char *hook = request();
    put("{\"ok\":true,\"data\":{");
    if (equal(hook,"keygen")) return finish(generate());
    if (equal(hook,"build_uri")) return finish(build());
    if (equal(hook,"parse_uri")) return finish(parse());
    if (equal(hook,"transform_fields")) return finish(transform());
    return finish(0);
}
