#include <stdio.h>
#include <string.h>
#include "crypto.h"

int crypto_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p);
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long n, const unsigned char *pk);

static int hex_eq(const unsigned char *data, const char *hex) {
    unsigned long long i = 0;
    while (hex[i] != 0) {
        unsigned int value;
        if (sscanf(hex + i, "%2x", &value) != 1) return 0;
        if (data[i / 2] != (unsigned char)value) return 0;
        i += 2;
    }
    return 1;
}

static int from_hex(const char *hex, unsigned char *out, unsigned long long len) {
    unsigned long long i;
    for (i = 0; i < len; i++) {
        unsigned int value;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) return -1;
        out[i] = (unsigned char)value;
    }
    return 0;
}

int main(void) {
    unsigned char out[64];
    unsigned char ikm[22];
    unsigned char salt[13];
    unsigned char info[10];
    int i;
    sha256((const unsigned char *)"", 0, out);
    if (!hex_eq(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) {
        fprintf(stderr, "sha256 empty\n");
        return 1;
    }
    sha256((const unsigned char *)"abc", 3, out);
    if (!hex_eq(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
        fprintf(stderr, "sha256 abc\n");
        return 1;
    }
    for (i = 0; i < 22; i++) ikm[i] = 0x0b;
    for (i = 0; i < 13; i++) salt[i] = (unsigned char)i;
    for (i = 0; i < 10; i++) info[i] = (unsigned char)(0xf0 + i);
    if (hkdf_sha256(ikm, 22, salt, 13, info, 10, out, 42) != 0
        || !hex_eq(out, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")) {
        fprintf(stderr, "hkdf rfc\n");
        return 1;
    }
    if (hkdf_sha256((const unsigned char *)"ikm", 3, (const unsigned char *)"salt", 4, (const unsigned char *)"seraphim-native-v3", 18, out, 32) != 0
        || !hex_eq(out, "5658b87358142f5cef565bab8a1730f1fd71ec5c2bd394e581a1d6b5729e79e6")) {
        fprintf(stderr, "hkdf native\n");
        return 1;
    }
    {
        char text[45];
        unsigned char raw[32];
        for (i = 0; i < 32; i++) raw[i] = 1;
        b64_32(raw, text);
        if (strcmp(text, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=") != 0) {
            fprintf(stderr, "b64 %s\n", text);
            return 1;
        }
    }
    {
        unsigned char key[32];
        unsigned char packed[28 + 11];
        unsigned long long opened = 0;
        const char *hex = "09090909090909090909090944e9e5e7cddda318d407b8659dcede6d29c3a114cd7fa25cb44123";
        for (i = 0; i < 32; i++) key[i] = 7;
        from_hex(hex, packed, 39);
        if (aes_open(key, packed, 39, out, sizeof out, &opened) != 0 || opened != 11 || memcmp(out, "class-bytes", 11) != 0) {
            fprintf(stderr, "aes\n");
            return 1;
        }
        key[0] ^= 1;
        if (aes_open(key, packed, 39, out, sizeof out, &opened) == 0) {
            fprintf(stderr, "aes other key\n");
            return 1;
        }
    }
    {
        unsigned char scalar[32];
        unsigned char point[32];
        unsigned char shared[32];
        from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", scalar, 32);
        from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", point, 32);
        if (crypto_scalarmult(shared, scalar, point) != 0
            || !hex_eq(shared, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")) {
            fprintf(stderr, "x25519\n");
            return 1;
        }
    }
    {
        unsigned char pk[32];
        unsigned char hash[32];
        unsigned char sig[64];
        unsigned char sm[96];
        unsigned char message[96];
        unsigned long long mlen = 0;
        int n;
        from_hex("24dab53aa15bd30500aa4f2058fc38ec50d1523cfa6b13a53c506e83f7dacbb1", pk, 32);
        from_hex("8234e5a6c7a49fb537b7dc7f975e5a33a5f7d86a0ff4ddc0d39f30ad1057e2bb", hash, 32);
        from_hex("b84135971aa2e7f6a4d42848cd597fdd587203a4d2aad4706d17ed482316b97c20bbe1befdccc2d3b574f22348a60668128e980cc909e236999cdae4ed401a09", sig, 64);
        for (n = 0; n < 64; n++) sm[n] = sig[n];
        for (n = 0; n < 32; n++) sm[64 + n] = hash[n];
        if (crypto_sign_open(message, &mlen, sm, 96, pk) != 0 || mlen != 32 || memcmp(message, hash, 32) != 0) {
            fprintf(stderr, "ed25519\n");
            return 1;
        }
        sm[0] ^= 1;
        if (crypto_sign_open(message, &mlen, sm, 96, pk) == 0) {
            fprintf(stderr, "ed25519 forged\n");
            return 1;
        }
    }
    printf("prologue crypto ok\n");
    return 0;
}
