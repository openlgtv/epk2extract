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
                    const uint8_t *in, uint8_t *out, size_t len){
	return aes_decrypt_blocks(KEY_CBC, key, key_bits, iv, in, out, len);
}

KeyPair *find_AES_key(uint8_t *in_data, size_t in_data_size, CompareFunc fCompare, int key_type, void **dataOut, int verbose){
	int found = 0;

	if(keyFileName == NULL){
		err_exit("No key file selected!\n");
	}

	FILE *fp = fopen(keyFileName, "r");
	if (fp == NULL) {
		fprintf(stderr, "Error: Cannot open key file.\n");
		return NULL;
	}

	uint8_t key_buf[MAX_KEY_SIZE];
	uint8_t iv_buf[MAX_KEY_SIZE];
	memset(&key_buf, 0x00, sizeof(key_buf));
	memset(&iv_buf, 0x00, sizeof(iv_buf));

	ssize_t read;
	size_t len = 0;
	char *line = NULL;

	while ((read = getline(&line, &len, fp)) != -1) {
		if ((line[0] == '#') || (line[0] == '\0') ||
		    (line[0] == '\n') || (line[0] == '\r')) {
			/* skip commented or empty line */
			continue;
		}

		char *pos = line;
		uint8_t *buf = (uint8_t *)&key_buf;

		size_t count;
		if(verbose){
			printf("[+] Trying AES Key ");
		}

		read_key:
		for (count = 0; count < MAX_KEY_SIZE; count++) {
			if(!isprint(*pos) || *pos == ','){
				break;
			}
			if(!sscanf(pos, "%2hhx", &buf[count])){
				break;
			}
			if(verbose){
				printf("%02X", buf[count]);
			}
			pos += 2;
		}
		if(key_type == KEY_CBC && *pos == ','){ //repeat for IV
			buf = (uint8_t *)&iv_buf;
			pos++;
			if(verbose)
				printf(", IV: ");
			goto read_key;
		}

		int key_bits = count * 8;
		if(verbose){
			printf(" (aes %d) %s\n", key_bits, pos);
		}

		if(key_bits != 128 && key_bits != 192 && key_bits != 256){
			/* AES_set_decrypt_key() would have failed here too (unchecked) */
			continue;
		}

		uint8_t *tmp_data = calloc(1, in_data_size);

		switch(key_type){
			case KEY_CBC:
				if(aes_decrypt_cbc(key_buf, key_bits, iv_buf, in_data, tmp_data, in_data_size) != 0){
					free(tmp_data);
					continue;
				}
				break;
			case KEY_ECB:
				if(aes_decrypt_ecb(key_buf, key_bits, in_data, tmp_data, in_data_size) != 0){
					free(tmp_data);
					continue;
				}
				break;
			default:
				err_exit("Unsupported key type %d\n", key_type);
				break;
		}

		found = fCompare(tmp_data, in_data_size) > 0;

		if(found && dataOut != NULL){
			*dataOut = tmp_data;
		} else {
			free(tmp_data);
		}

		if(found){
			KeyPair *key = calloc(1, sizeof(KeyPair));
			memcpy(key->keybuf, key_buf, sizeof(key->keybuf));
			key->key_bits = key_bits;
			if(key_type == KEY_CBC){
				memcpy(&(key->ivec), &iv_buf, sizeof(iv_buf));
			}
			free(line);
			fclose(fp);
			return key;
		}
	}

	if(line != NULL){
		free(line);
	}

	fclose(fp);

	return NULL;
}
