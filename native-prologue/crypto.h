#pragma once

void wipe_bytes(void *ptr, unsigned long long len);
void sha256(const unsigned char *data, unsigned long long len, unsigned char out[32]);
int hkdf_sha256(const unsigned char *ikm, unsigned long long ikm_len, const unsigned char *salt, unsigned long long salt_len, const unsigned char *info, unsigned long long info_len, unsigned char *out, unsigned long long out_len);
int b64_32(const unsigned char in[32], char out[45]);
int aes_open(const unsigned char key[32], const unsigned char *packed, unsigned long long packed_len, unsigned char *out, unsigned long long out_cap, unsigned long long *out_len);
