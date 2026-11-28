#include <windows.h>
#include <bcrypt.h>
#include <intrin.h>
#include "crypto.h"

int crypto_scalarmult_base(unsigned char *q, const unsigned char *n);
int crypto_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p);
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long n, const unsigned char *pk);

typedef struct SeraphimArgs {
    unsigned char *body;
    unsigned long long body_len;
    const unsigned char *token;
    unsigned long long token_len;
    const unsigned char *endpoint;
    unsigned long long endpoint_len;
    const unsigned char *pin;
    void *env;
    void *loader;
    void *net;
    int (*define_class)(void *env, void *loader, const unsigned char *name, unsigned long long name_len, const unsigned char *bytes, unsigned long long len);
    int (*install_jar)(void *env, void *loader, const unsigned char *bytes, unsigned long long len);
    int (*send)(void *net, const unsigned char *data, unsigned long long len);
    int (*recv)(void *net, unsigned char *data, unsigned long long cap);
    const unsigned char *self;
    unsigned long long self_len;
} SeraphimArgs;

static int header_has(const unsigned char *data, unsigned long long len, const char *text) {
    unsigned long long n = 0;
    unsigned long long i;
    unsigned long long j;
    while (text[n] != 0) n++;
    if (n == 0 || len < n) return 0;
    for (i = 0; i + n <= len; i++) {
        for (j = 0; j < n; j++) {
            unsigned char a = data[i + j];
            unsigned char b = (unsigned char)text[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
            if (a != b) break;
        }
        if (j == n) return 1;
    }
    return 0;
}

static int span_eq(const unsigned char *data, unsigned long long len, const char *text) {
    unsigned long long i = 0;
    while (text[i] != 0) {
        if (i >= len || data[i] != (unsigned char)text[i]) return 0;
        i++;
    }
    return 1;
}

static int send_all(SeraphimArgs *args, const unsigned char *data, unsigned long long len) {
    unsigned long long off = 0;
    while (off < len) {
        int wrote = args->send(args->net, data + off, len - off);
        if (wrote <= 0) return -1;
        off += (unsigned long long)wrote;
    }
    return 0;
}

static int recv_some(SeraphimArgs *args, unsigned char *data, unsigned long long cap) {
    if (cap == 0 || cap > 0x7fffffff) return -1;
    return args->recv(args->net, data, cap);
}

static int http_exchange(SeraphimArgs *args, const unsigned char *req, unsigned long long req_len, unsigned char out[192]) {
    unsigned char buf[2048];
    unsigned long long used = 0;
    unsigned long long header = 0;
    unsigned long long i;
    int seen = 0;
    if (send_all(args, req, req_len) != 0) return -1;
    while (used + 1 < sizeof buf && !seen) {
        int got = recv_some(args, buf + used, sizeof buf - used);
        if (got <= 0) return -1;
        used += (unsigned long long)got;
        for (i = 0; i + 3 < used; i++) {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
                header = i + 4;
                seen = 1;
                break;
            }
        }
    }
    if (!seen || header < 12) return -1;
    if (!span_eq(buf, header, "HTTP/1.1 200") && !span_eq(buf, header, "HTTP/1.0 200")) return -1;
    if (!header_has(buf, header, "Content-Length: 192")) return -1;
    while (used < header + 192) {
        int got = recv_some(args, buf + used, sizeof buf - used);
        if (got <= 0) return -1;
        used += (unsigned long long)got;
        if (used > sizeof buf) return -1;
    }
    if (!span_eq(buf + header, 4, "NRES")) return -1;
    for (i = 0; i < 192; i++) out[i] = buf[header + i];
    wipe_bytes(buf, sizeof buf);
    return 0;
}

static int path_of(const unsigned char *endpoint, unsigned long long len, unsigned long long *host_at, unsigned long long *host_len, unsigned long long *path_at, unsigned long long *path_len) {
    unsigned long long i;
    if (len < 20 || len > 512 || !span_eq(endpoint, len, "http://127.0.0.1:")) return -1;
    i = 17;
    *host_at = 7;
    while (i < len && endpoint[i] != '/') i++;
    if (i >= len || i == 17) return -1;
    *host_len = i - 7;
    *path_at = i;
    *path_len = len - i;
    return 0;
}

static int name_has(const unsigned short *chars, unsigned long len, const char *needle) {
    unsigned long n = 0;
    unsigned long i;
    unsigned long j;
    while (needle[n] != 0) n++;
    if (n == 0 || len < n) return 0;
    for (i = 0; i + n <= len; i++) {
        for (j = 0; j < n; j++) {
            unsigned short c = chars[i + j];
            unsigned char b = (unsigned char)needle[j];
            if (c >= 'A' && c <= 'Z') c = (unsigned short)(c + 32);
            if (c > 127 || (unsigned char)c != b) break;
        }
        if (j == n) return 1;
    }
    return 0;
}

static int system_dbghelp(unsigned char *entry) {
    unsigned short len = *(unsigned short *)(entry + 0x48);
    unsigned short *chars = *(unsigned short **)(entry + 0x50);
    unsigned long count;
    if (len < 2 || len > 1024 || !chars) return 0;
    count = (unsigned long)len / 2;
    return name_has(chars, count, "\\windows\\system32\\") || name_has(chars, count, "\\windows\\syswow64\\");
}

static int module_hit(unsigned char *peb) {
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *head;
    unsigned char *link;
    int n = 0;
    if (!ldr) return 0;
    head = ldr + 0x20;
    link = *(unsigned char **)head;
    while (link && link != head && n < 512) {
        unsigned char *entry = link - 0x10;
        unsigned short len = *(unsigned short *)(entry + 0x58);
        unsigned short *chars = *(unsigned short **)(entry + 0x60);
        if (len >= 2 && len < 512 && chars) {
            unsigned long count = (unsigned long)len / 2;
            if (name_has(chars, count, "frida") || name_has(chars, count, "x64dbg")
                    || name_has(chars, count, "x32dbg") || name_has(chars, count, "scylla")
                    || name_has(chars, count, "ollydbg") || name_has(chars, count, "vehdebug")
                    || name_has(chars, count, "jdwp") || name_has(chars, count, "sharpod")
                    || name_has(chars, count, "titanhide") || name_has(chars, count, "hyperhide")
                    || name_has(chars, count, "apimonitor") || name_has(chars, count, "instrument.dll")) return 1;
            if (name_has(chars, count, "dbghelp") && !system_dbghelp(entry)) return 1;
        }
        link = *(unsigned char **)link;
        n++;
    }
    return 0;
}

static int regs_armed(HANDLE thread) {
    __declspec(align(16)) unsigned char ctx[sizeof(CONTEXT)];
    unsigned int i;
    if (sizeof(CONTEXT) < 0x78) return 0;
    for (i = 0; i < sizeof ctx; i++) ctx[i] = 0;
    *(unsigned long *)(ctx + 0x30) = 0x00100010ul;
    if (!GetThreadContext(thread, (CONTEXT *)ctx)) return 0;
    return ((*(unsigned long long *)(ctx + 0x70)) & 0xffull) != 0;
}

static int debug_regs(void) {
    return regs_armed((HANDLE)(LONG_PTR)-2);
}

static unsigned char debug_sample(void) {
    unsigned char *peb = (unsigned char *)__readgsqword(0x60);
    unsigned long flag;
    if (!peb) return 1;
    if (peb[2] != 0) return 1;
    flag = *(unsigned long *)(peb + 0xBC);
    if (flag & 0x70ul) return 1;
    if (module_hit(peb)) return 1;
    if (debug_regs()) return 1;
    return 0;
}

__declspec(dllexport) int seraphim_attest(const unsigned char *self, unsigned long long self_len, unsigned char *out) {
    if (self == 0 || out == 0 || self_len < 64 || self_len > 64 * 1024) return -1;
    sha256(self, self_len, out);
    return debug_sample();
}

__declspec(dllexport) int seraphim_prologue(SeraphimArgs *args) {
    unsigned char secret[32];
    unsigned char pub[32];
    unsigned char shared[32];
    unsigned char wrap[32];
    unsigned char product_key[32];
    unsigned char response[192];
    unsigned char transcript[4608];
    unsigned char request[8192];
    unsigned char *plain = 0;
    unsigned char opened[96];
    unsigned char hash[32];
    unsigned char image_hash[32];
    unsigned char sm[96];
    char pub_b64[45];
    char eph_b64[45];
    char nonce_b64[45];
    char hash_b64[45];
    unsigned char sample;
    unsigned long long host_at, host_len, path_at, path_len;
    unsigned long long req_len = 0;
    unsigned long long body_at;
    unsigned long long trans_len = 0;
    unsigned long long plain_len = 0;
    unsigned long long name_len;
    unsigned long long class_len;
    unsigned long long mlen = 0;
    unsigned long long i;
    const char *info = "seraphim-native-v3";
    int rc = -1;
    if (args == 0 || args->body == 0 || args->token == 0 || args->endpoint == 0 || args->pin == 0) return -1;
    if (args->define_class == 0 || args->send == 0 || args->recv == 0) return -1;
    if (args->token_len == 0 || args->token_len > 4096 || args->body_len < 28 || args->body_len > (16ull * 1024ull * 1024ull) + 28ull) return -1;
    if (args->self == 0 || args->self_len < 64 || args->self_len > 64 * 1024) return -1;
    if (path_of(args->endpoint, args->endpoint_len, &host_at, &host_len, &path_at, &path_len) != 0) return -1;
    sha256(args->self, args->self_len, image_hash);
    sample = debug_sample();
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, secret, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) goto done;
    if (crypto_scalarmult_base(pub, secret) != 0) goto done;
    {
        const char *prefix = "POST ";
        const char *mid = "/seraphim/native HTTP/1.1\r\nHost: ";
        const char *tail = "\r\nContent-Type: application/octet-stream\r\nContent-Length: ";
        const char *end = "\r\nConnection: close\r\n\r\n";
        unsigned long long content = 38 + args->token_len + 33;
        char length[8];
        int digits = 0;
        unsigned long long rest = content;
        if (rest == 0) length[digits++] = '0';
        while (rest > 0 && digits < 8) {
            length[digits++] = (char)('0' + (rest % 10));
            rest /= 10;
        }
        for (i = 0; prefix[i] != 0; i++) request[req_len++] = (unsigned char)prefix[i];
        for (i = 0; i < path_len; i++) request[req_len++] = args->endpoint[path_at + i];
        for (i = 0; mid[i] != 0; i++) request[req_len++] = (unsigned char)mid[i];
        for (i = 0; i < host_len; i++) request[req_len++] = args->endpoint[host_at + i];
        for (i = 0; tail[i] != 0; i++) request[req_len++] = (unsigned char)tail[i];
        while (digits > 0) request[req_len++] = (unsigned char)length[--digits];
        for (i = 0; end[i] != 0; i++) request[req_len++] = (unsigned char)end[i];
        body_at = req_len;
        request[req_len++] = 'N';
        request[req_len++] = 'H';
        request[req_len++] = 'L';
        request[req_len++] = 'O';
        for (i = 0; i < 32; i++) request[req_len++] = pub[i];
        request[req_len++] = (unsigned char)(args->token_len >> 8);
        request[req_len++] = (unsigned char)args->token_len;
        for (i = 0; i < args->token_len; i++) request[req_len++] = args->token[i];
        for (i = 0; i < 32; i++) request[req_len++] = image_hash[i];
        request[req_len++] = sample;
        if (req_len != body_at + content || req_len > sizeof request) goto done;
    }
    if (http_exchange(args, request, req_len, response) != 0) goto done;
    b64_32(pub, pub_b64);
    b64_32(response + 4, eph_b64);
    b64_32(response + 36, nonce_b64);
    {
        const char *label = "native-v3\n";
        for (i = 0; label[i] != 0; i++) transcript[trans_len++] = (unsigned char)label[i];
        for (i = 0; i < args->token_len; i++) transcript[trans_len++] = args->token[i];
        transcript[trans_len++] = '\n';
        for (i = 0; pub_b64[i] != 0; i++) transcript[trans_len++] = (unsigned char)pub_b64[i];
        transcript[trans_len++] = '\n';
        for (i = 0; eph_b64[i] != 0; i++) transcript[trans_len++] = (unsigned char)eph_b64[i];
        transcript[trans_len++] = '\n';
        for (i = 0; nonce_b64[i] != 0; i++) transcript[trans_len++] = (unsigned char)nonce_b64[i];
        b64_32(image_hash, hash_b64);
        transcript[trans_len++] = '\n';
        for (i = 0; hash_b64[i] != 0; i++) transcript[trans_len++] = (unsigned char)hash_b64[i];
        transcript[trans_len++] = '\n';
        if (sample == 0) {
            transcript[trans_len++] = '0';
        } else {
            char digits[4];
            int n = 0;
            unsigned int value = sample;
            while (value > 0 && n < 4) {
                digits[n++] = (char)('0' + (value % 10));
                value /= 10;
            }
            while (n > 0) transcript[trans_len++] = (unsigned char)digits[--n];
        }
    }
    sha256(transcript, trans_len, hash);
    for (i = 0; i < 64; i++) sm[i] = response[68 + i];
    for (i = 0; i < 32; i++) sm[64 + i] = hash[i];
    if (crypto_sign_open(opened, &mlen, sm, 96, args->pin) != 0 || mlen != 32) goto done;
    if (crypto_scalarmult(shared, secret, response + 4) != 0) goto done;
    {
        unsigned char salt[96];
        for (i = 0; i < 32; i++) salt[i] = pub[i];
        for (i = 0; i < 32; i++) salt[32 + i] = response[4 + i];
        for (i = 0; i < 32; i++) salt[64 + i] = response[36 + i];
        if (hkdf_sha256(shared, 32, salt, 96, (const unsigned char *)info, 18, wrap, 32) != 0) {
            wipe_bytes(salt, sizeof salt);
            goto done;
        }
        wipe_bytes(salt, sizeof salt);
    }
    if (aes_open(wrap, response + 132, 60, product_key, 32, &plain_len) != 0 || plain_len != 32) goto done;
    {
        unsigned char again[32];
        sha256(args->self, args->self_len, again);
        if (debug_sample() != 0) {
            wipe_bytes(again, sizeof again);
            goto done;
        }
        for (i = 0; i < 32; i++) {
            if (again[i] != image_hash[i]) {
                wipe_bytes(again, sizeof again);
                goto done;
            }
        }
        wipe_bytes(again, sizeof again);
    }
    plain = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, args->body_len);
    if (!plain) goto done;
    if (aes_open(product_key, args->body, args->body_len, plain, args->body_len, &plain_len) != 0) goto done;
    if (plain_len < 4 || plain_len > 16ull * 1024ull * 1024ull) goto done;
    if (plain[0] == 'P' && plain[1] == 'K' && plain[2] == 3 && plain[3] == 4) {
        if (args->install_jar == 0 || args->install_jar(args->env, args->loader, plain, plain_len) != 0) goto done;
        rc = 0;
        goto done;
    }
    name_len = ((unsigned long long)plain[0] << 8) | plain[1];
    if (name_len == 0 || name_len > 128 || plain_len < 2 + name_len + 4) goto done;
    class_len = plain_len - 2 - name_len;
    if (args->define_class(args->env, args->loader, plain + 2, name_len, plain + 2 + name_len, class_len) != 0) goto done;
    rc = 0;
done:
    wipe_bytes(secret, sizeof secret);
    wipe_bytes(pub, sizeof pub);
    wipe_bytes(shared, sizeof shared);
    wipe_bytes(wrap, sizeof wrap);
    wipe_bytes(product_key, sizeof product_key);
    wipe_bytes(response, sizeof response);
    wipe_bytes(transcript, sizeof transcript);
    wipe_bytes(request, sizeof request);
    if (plain) {
        wipe_bytes(plain, args->body_len);
        HeapFree(GetProcessHeap(), 0, plain);
    }
    wipe_bytes(opened, sizeof opened);
    wipe_bytes(hash, sizeof hash);
    wipe_bytes(image_hash, sizeof image_hash);
    wipe_bytes(sm, sizeof sm);
    wipe_bytes(args->body, args->body_len);
    return rc;
}
