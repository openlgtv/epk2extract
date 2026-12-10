/**
 * Copyright 2016 Smx <smxdev4@gmail.com>
 * All right reserved
 */
#ifndef __UTIL_CRYPTO_H
#define __UTIL_CRYPTO_H
#include <stdint.h>
#include <openssl/aes.h>

#if (OPENSSL_VERSION_NUMBER < 0x10100000L) || defined (LIBRESSL_VERSION_NUMBER)
#define EVP_MD_CTX_new EVP_MD_CTX_create
#define EVP_MD_CTX_free EVP_MD_CTX_destroy
#endif

#define KEY_ECB (1 << 0)
#define KEY_CBC (1 << 1)

typedef int (*CompareFunc)(uint8_t *data, size_t size);

void setKeyFile(const char *keyFile);
void setKeyFile_LG();
void setKeyFile_MTK();

uint8_t *getLastKey();
uint8_t *getLastIV();

#define MAX_KEY_SIZE (AES_BLOCK_SIZE * 2) // AES-256

typedef struct {
    uint8_t keybuf[MAX_KEY_SIZE]; /* raw AES key */
    int key_bits;                 /* 128, 192 or 256 */
    uint8_t ivec[MAX_KEY_SIZE];
} KeyPair;

/*
 * Decrypt 'len' bytes (ECB/CBC, no padding). Only whole 16-byte blocks are
 * processed; a trailing partial block is left untouched. 'in' and 'out' may
 * be the same buffer. Returns 0 on success, -1 on error.
 */
int aes_decrypt_ecb(const uint8_t *key, int key_bits,
                    const uint8_t *in, uint8_t *out, size_t len);
int aes_decrypt_cbc(const uint8_t *key, int key_bits, const uint8_t *iv,
                    const uint8_t *in, uint8_t *out, size_t len);

KeyPair *find_AES_key(
    uint8_t *in_data, size_t in_data_size, CompareFunc fCompare,
    int key_type, void **dataOut, int verbose
);

#endif
