/**
 * Miscellaneous utilities
 * Copyright 2016 Smx <smxdev4@gmail.com>
 * All right reserved
 */
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/aes.h>
#include "config.h"
#include "util.h"
#include "util_crypto.h"

static char *keyFileName = NULL;

void setKeyFile(const char *keyFile){
	if(keyFileName != NULL)
		free(keyFileName);
	keyFileName = (char *)keyFile;
}

void setKeyFile_LG(){
	char *path;
	asprintf(&path, "%s/AES.key", config_opts.config_dir);
	setKeyFile(path);
}

void setKeyFile_MTK(){
	char *path;
	asprintf(&path, "%s/MTK.key", config_opts.config_dir);
	setKeyFile(path);
}

/* EVP takes int lengths, so large buffers are processed in chunks */
#define EVP_CHUNK_SIZE (1 << 30)

static const EVP_CIPHER *get_aes_cipher(int key_bits, int key_type){
	switch(key_bits){
		case 128: return (key_type == KEY_CBC) ? EVP_aes_128_cbc() : EVP_aes_128_ecb();
		case 192: return (key_type == KEY_CBC) ? EVP_aes_192_cbc() : EVP_aes_192_ecb();
		case 256: return (key_type == KEY_CBC) ? EVP_aes_256_cbc() : EVP_aes_256_ecb();
	}
	return NULL;
}

static int aes_decrypt_blocks(int key_type, const uint8_t *key, int key_bits,
                              const uint8_t *iv, const uint8_t *in, uint8_t *out, size_t len){
	const EVP_CIPHER *cipher = get_aes_cipher(key_bits, key_type);
	EVP_CIPHER_CTX *ctx;
	int ret = -1;

	if(cipher == NULL)
		return -1;
	if((ctx = EVP_CIPHER_CTX_new()) == NULL)
		return -1;

	if(EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) != 1)
		goto done;
	/* Only whole blocks are processed, so no padding */
	EVP_CIPHER_CTX_set_padding(ctx, 0);

	len &= ~((size_t)AES_BLOCK_SIZE - 1);
	while(len > 0){
		int outl = 0;
		int chunk = (len > EVP_CHUNK_SIZE) ? EVP_CHUNK_SIZE : (int)len;
		if(EVP_DecryptUpdate(ctx, out, &outl, in, chunk) != 1 || outl != chunk)
			goto done;
		in += chunk;
		out += chunk;
		len -= chunk;
	}
	ret = 0;
done:
	EVP_CIPHER_CTX_free(ctx);
	return ret;
}

int aes_decrypt_ecb(const uint8_t *key, int key_bits,
                    const uint8_t *in, uint8_t *out, size_t len){
	return aes_decrypt_blocks(KEY_ECB, key, key_bits, NULL, in, out, len);
}

int aes_decrypt_cbc(const uint8_t *key, int key_bits, const uint8_t *iv,
