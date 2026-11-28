#include <windows.h>
#include <bcrypt.h>

void *memcpy(void *dst, const void *src, unsigned long long len) {
    unsigned char *out = (unsigned char *)dst;
    const unsigned char *in = (const unsigned char *)src;
    unsigned long long i;
    for (i = 0; i < len; i++) out[i] = in[i];
    return dst;
}

void *memset(void *dst, int value, unsigned long long len) {
    unsigned char *out = (unsigned char *)dst;
    unsigned long long i;
    for (i = 0; i < len; i++) out[i] = (unsigned char)value;
    return dst;
}

void wipe_bytes(void *ptr, unsigned long long len) {
    volatile unsigned char *bytes = (volatile unsigned char *)ptr;
    while (len--) {
        *bytes++ = 0;
    }
}

void randombytes(unsigned char *buf, unsigned long long len) {
    if (buf == 0 || len > 0xffffffffu) {
        return;
    }
    BCryptGenRandom(NULL, buf, (unsigned long)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

static unsigned int rotr(unsigned int x, unsigned int n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_block(unsigned int *state, const unsigned char *block) {
    static const unsigned int k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };
    unsigned int w[64];
    unsigned int a, b, c, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((unsigned int)block[i * 4] << 24) | ((unsigned int)block[i * 4 + 1] << 16)
            | ((unsigned int)block[i * 4 + 2] << 8) | block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        unsigned int s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        unsigned int s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];
    for (i = 0; i < 64; i++) {
        unsigned int s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        unsigned int ch = (e & f) ^ ((~e) & g);
        unsigned int t1 = h + s1 + ch + k[i] + w[i];
        unsigned int s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        unsigned int maj = (a & b) ^ (a & c) ^ (b & c);
        unsigned int t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void sha256(const unsigned char *data, unsigned long long len, unsigned char out[32]) {
    unsigned int state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    unsigned char block[64];
    unsigned long long offset = 0;
    unsigned long long bits = len * 8;
    int i;
    while (len - offset >= 64) {
        sha256_block(state, data + offset);
        offset += 64;
    }
    for (i = 0; i < 64; i++) block[i] = 0;
    for (i = 0; offset + (unsigned long long)i < len; i++) block[i] = data[offset + i];
    block[i++] = 0x80;
    if (i > 56) {
        sha256_block(state, block);
        for (i = 0; i < 64; i++) block[i] = 0;
    }
    for (i = 0; i < 8; i++) block[63 - i] = (unsigned char)(bits >> (8 * i));
    sha256_block(state, block);
    for (i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(state[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(state[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(state[i] >> 8);
        out[i * 4 + 3] = (unsigned char)state[i];
    }
    wipe_bytes(state, sizeof state);
    wipe_bytes(block, sizeof block);
}

static void hmac_sha256(const unsigned char *key, unsigned long long key_len, const unsigned char *data, unsigned long long data_len, unsigned char out[32]) {
    unsigned char k[64];
    unsigned char inner[32];
    unsigned char buf[64 + 256];
    unsigned long long i;
    unsigned long long total;
    if (data_len > 256) {
        wipe_bytes(out, 32);
        return;
    }
    for (i = 0; i < 64; i++) k[i] = 0;
    if (key_len > 64) {
        sha256(key, key_len, k);
    } else {
        for (i = 0; i < key_len; i++) k[i] = key[i];
    }
    for (i = 0; i < 64; i++) buf[i] = (unsigned char)(k[i] ^ 0x36);
    for (i = 0; i < data_len; i++) buf[64 + i] = data[i];
    sha256(buf, 64 + data_len, inner);
    for (i = 0; i < 64; i++) buf[i] = (unsigned char)(k[i] ^ 0x5c);
    for (i = 0; i < 32; i++) buf[64 + i] = inner[i];
    sha256(buf, 96, out);
    total = sizeof k + sizeof inner + sizeof buf;
    wipe_bytes(k, 64);
    wipe_bytes(inner, 32);
    wipe_bytes(buf, sizeof buf);
    (void)total;
}

int hkdf_sha256(const unsigned char *ikm, unsigned long long ikm_len, const unsigned char *salt, unsigned long long salt_len, const unsigned char *info, unsigned long long info_len, unsigned char *out, unsigned long long out_len) {
    unsigned char prk[32];
    unsigned char previous[32];
    unsigned char block[32];
    unsigned char msg[128];
    unsigned long long offset = 0;
    unsigned char counter = 1;
    if (out_len == 0 || out_len > 64 || info_len > 64 || salt_len == 0 || salt_len > 128) return -1;
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    previous[0] = 0;
    while (offset < out_len) {
        unsigned long long msg_len = 0;
        unsigned long long i;
        unsigned long long take;
        if (counter > 1) {
            for (i = 0; i < 32; i++) msg[msg_len++] = previous[i];
        }
        for (i = 0; i < info_len; i++) msg[msg_len++] = info[i];
        msg[msg_len++] = counter;
        hmac_sha256(prk, 32, msg, msg_len, block);
        take = out_len - offset;
        if (take > 32) take = 32;
        for (i = 0; i < take; i++) out[offset + i] = block[i];
        for (i = 0; i < 32; i++) previous[i] = block[i];
        offset += take;
        counter++;
    }
    wipe_bytes(prk, sizeof prk);
    wipe_bytes(previous, sizeof previous);
    wipe_bytes(block, sizeof block);
    wipe_bytes(msg, sizeof msg);
    return 0;
}

int b64_32(const unsigned char in[32], char out[45]) {
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i;
    int o = 0;
    for (i = 0; i < 30; i += 3) {
        unsigned int v = ((unsigned int)in[i] << 16) | ((unsigned int)in[i + 1] << 8) | in[i + 2];
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = table[(v >> 6) & 63];
        out[o++] = table[v & 63];
    }
    out[o++] = table[(in[30] >> 2) & 63];
    out[o++] = table[((in[30] & 3) << 4) | (in[31] >> 4)];
    out[o++] = table[(in[31] & 15) << 2];
    out[o++] = '=';
    out[o] = 0;
    return o;
}

int aes_open(const unsigned char key[32], const unsigned char *packed, unsigned long long packed_len, unsigned char *out, unsigned long long out_cap, unsigned long long *out_len) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE hkey = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    unsigned char *info = (unsigned char *)&auth;
    unsigned long long ct_len;
    unsigned long written = 0;
    int i;
    int rc = -1;
    if (packed_len < 28 || packed_len - 28 > out_cap) return -1;
    ct_len = packed_len - 28;
    for (i = 0; i < (int)sizeof auth; i++) info[i] = 0;
    auth.cbSize = sizeof auth;
    auth.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
    auth.pbNonce = (unsigned char *)packed;
    auth.cbNonce = 12;
    auth.pbTag = (unsigned char *)packed + 12 + ct_len;
    auth.cbTag = 16;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0))) return -1;
    if (!BCRYPT_SUCCESS(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (unsigned char *)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return -1;
    }
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(alg, &hkey, NULL, 0, (unsigned char *)key, 32, 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return -1;
    }
    if (BCRYPT_SUCCESS(BCryptDecrypt(hkey, (unsigned char *)packed + 12, (unsigned long)ct_len, &auth, NULL, 0, out, (unsigned long)out_cap, &written, 0))) {
        *out_len = written;
        rc = 0;
    }
    BCryptDestroyKey(hkey);
    BCryptCloseAlgorithmProvider(alg, 0);
    return rc;
}
