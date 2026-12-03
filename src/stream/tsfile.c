/**
 * TS file Decryption
 * (C) 2020 the epk2extract authors
 **/

/* Transport Stream Header (or 4-byte prefix) consists of 32-bit:
	Sync byte						8bit	0x47
	Transport Error Indicator (TEI)	1bit	Set by demodulator if can't correct errors in the stream, to tell the demultiplexer that the packet
											has an uncorrectable error [11]
	Payload Unit Start Indicator	1bit	1 means start of PES data or PSI otherwise zero only.
	Transport Priority				1bit	1 means higher priority than other packets with the same PID.
	PID								13bit	Packet ID
	Scrambling control				2bit	'00' = Not scrambled. The following per DVB spec:[12]
											'01' = Reserved for future use, '10' = Scrambled with even key, '11' = Scrambled with odd key
	Adaptation field exist			2bit	'01' = no adaptation fields, payload only, '10' = adaptation field only, '11' = adaptation field and payload
	Continuity counter				4bit	Incremented only when a payload is present (i.e., adaptation field exist is 01 or 11)[13]
*/

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <openssl/aes.h>

#include <sys/stat.h>
#include <unistd.h>

#include "util.h"
#include "stream/crc32.h"
#include "stream/tsfile.h"


#define TS_PACKET_SIZE 192
static EVP_CIPHER_CTX *aes_ctx = NULL;

/* Set up the AES-128 ECB decryption context used for the TS packets */
static int set_ts_key(const uint8_t key[16]) {
	if (aes_ctx == NULL && (aes_ctx = EVP_CIPHER_CTX_new()) == NULL)
		return -1;
	if (EVP_DecryptInit_ex(aes_ctx, EVP_aes_128_ecb(), NULL, key, NULL) != 1)
		return -1;
	/* Only whole blocks are processed, so no padding */
	EVP_CIPHER_CTX_set_padding(aes_ctx, 0);
	return 0;
}

static bool do_unwrap_func(const uint8_t unwrap_key[], const uint8_t aes_key[], uint8_t unwrapped_key[]) {
	puts("Wrapped key: ");
	for (unsigned int i = 0; i < 24; i++){
		printf("%02" PRIX8, aes_key[i]);
	}

	// 8 bytes of 0xB7 (B7B7B7B7B7B7B7B7)
	const uint8_t wrap_iv[8] = {0xB7, 0xB7, 0xB7, 0xB7, 0xB7, 0xB7, 0xB7, 0xB7};

	// unwrap 'aes_key' with 'unwrap_key' into 'unwrapped_key'
	// The caller treats an all-zero result as "unwrap failed". AES_unwrap_key()
	// zeroed its output on integrity failure; EVP does not guarantee that, so
	// the output is cleared explicitly.
	uint8_t tmp[24]; // EVP wants an output buffer of at least the input size
	memset(tmp, 0, sizeof(tmp));
	memset(unwrapped_key, 0, 16);

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (ctx != NULL) {
		int outl = 0;
		// Must be set before init, wrap mode is otherwise refused
		EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
		if (EVP_DecryptInit_ex(ctx, EVP_aes_128_wrap(), NULL, unwrap_key, wrap_iv) == 1
		 && EVP_DecryptUpdate(ctx, tmp, &outl, aes_key, 24) == 1
		 && outl == 16) {
			memcpy(unwrapped_key, tmp, 16);
		}
		EVP_CIPHER_CTX_free(ctx);
	}
	OPENSSL_cleanse(tmp, sizeof(tmp));

	uint8_t accum = 0;

	puts("\nUnwrapped key: ");
	for (unsigned int i = 0; i < 16; i++){
		printf("%02" PRIX8, unwrapped_key[i]);

		// Record any bits that are set
		accum |= unwrapped_key[i];
	}
	putchar('\n');

	// If all bits were zero, return false
	return (accum != 0);
}

static int setKey(char *keyPath) {
	int ret = -1;

	FILE *keyFile = fopen(keyPath, "r");
	if (keyFile == NULL) {
		fprintf(stderr, "%s not found.\n", keyPath);
		return ret;
	}

	struct stat statBuf;
	if((ret=fstat(fileno(keyFile), &statBuf)) < 0){
		fprintf(stderr, "setKey: stat failed\n");
		return ret;
	}

	bool doUnwrap;

	switch(statBuf.st_size){
		case 16:
			printf("=> Unwrapped AES-128 key detected\n");
			doUnwrap = false;
			break;
		case 24:
			printf("=> Wrapped AES-128 key detected\n");
			doUnwrap = true;
			break;
		default:
			fprintf(stderr, "Unknown or invalid key found (key size=%jd)\n", (intmax_t) statBuf.st_size);
			return -1;
	}
	int keySz = statBuf.st_size;

	uint8_t aes_key[keySz];
	memset(&aes_key, 0x00, keySz);

	int read = fread(&aes_key, keySz, 1, keyFile);
	fclose(keyFile);
	if(read != 1){
		fprintf(stderr, "key read error\n");
		return -1;
	}

	if(doUnwrap){
		uint8_t unwrapped_key[16];
		uint8_t unwrap_key[16];
		// set unwrap_key: 0x01, 0x02, 0x03, ... 0x0F
		for (int i = 0; i < sizeof(unwrap_key); i++){
			unwrap_key[i] = i;
			//printf("%02" PRIx8, unwrap_key[i]);
		}
		putchar('\n');

		if (!do_unwrap_func(unwrap_key, aes_key, unwrapped_key)) {
			// If unwrapping failed, try alternative KEK from ww#8543
			puts("Failed to unwrap key; trying again with alternative key encryption key...\n");
			const uint8_t unwrap_key2[16] = {0xb1, 0x52, 0x73, 0x3f, 0x68, 0x61, 0x3b, 0x6a, 0x40, 0x6c, 0x7a, 0xa4, 0xbe, 0x28, 0xb8, 0xb6};
			if (!do_unwrap_func(unwrap_key2, aes_key, unwrapped_key)) {
				puts("Failed to unwrap key\n");
				return -1;
			}
		}
		if (set_ts_key(unwrapped_key) != 0)
			return -1;
	}
	else {
		if (set_ts_key(aes_key) != 0)
			return -1;
	}

	return 0;
}

// minimum number of TS packets (sync bytes) that must be present
#define MIN_TS_PACKETS 3

uint8_t *findTsPacket(MFILE *tsFile, long offset){
	if(offset >= msize(tsFile)){
		return NULL;
	}
	uint8_t *head;
	uint8_t *cur;

	int syncPackets;

	do {
		// abort in case no valid sync is found in the first bytes of the file
		if(offset >= (TS_PACKET_SIZE * 2)){
			return NULL;
		}

		syncPackets = 0;

		// find initial sync position sequentially
		for(head = mdata(tsFile, uint8_t) + offset;
			moff(tsFile, head) < msize(tsFile) && *head != 0x47;
			head++
		);

		// EOF condition
		if(*head != 0x47) break;

		++syncPackets;
		cur = head;

		// found the initial sync. now check next packets
		for(int i=0;
			//
			syncPackets<MIN_TS_PACKETS
			&& moff (tsFile, cur) < msize(tsFile)
			&& cur[TS_PACKET_SIZE * i] == 0x47;
			//
			syncPackets++,
			cur+=TS_PACKET_SIZE,
			i++);

		// increase offset to be able to find the correct sync in case a "garbage" sync was found
		offset = moff(tsFile, head) + 1;
	} while(syncPackets<MIN_TS_PACKETS);

	if(syncPackets < MIN_TS_PACKETS){
		return NULL;
	}

	return head;
}

void writeHeaders(FILE *outFile){
	uint8_t outBuf[TS_PACKET_SIZE];

	{ // Construct and write PAT
		memset(outBuf, 0xFF, TS_PACKET_SIZE);
		uint8_t PAT[] = {
			0x47, 0x40, 0x00, 0x10, 0x00, 0x00, 0xB0, 0x0D,
			0x00, 0x06, 0xC7, 0x00, 0x00, 0x00, 0x01, 0xE0,
			0xB1, 0xA2, 0x89, 0x69, 0x78
		};
		memcpy(outBuf, &PAT, sizeof(PAT));
		fwrite(outBuf, 1, TS_PACKET_SIZE - 4, outFile);
	}

	{ // Write empty PMT
		memset(outBuf, 0xFF, TS_PACKET_SIZE);
		fwrite(outBuf, 1, TS_PACKET_SIZE - 4, outFile);
	}
}


struct tables {
	int number[8192];
	unsigned char type[8192];
	int pcr_count[8192];
};

#define AUDIO_TYPE_MPEG2 0x04
#define VIDEO_TYPE_H264 0x1B

static inline uint32_t pack_pid(int pid){
	return (0
		// reserved bits
		| 0x07 << 29
		// PID
		| ((pid & 0x1FFF) << 16)
		// reserved bits
		| 0x0F << 12
	) & 0xFFFFF;
}

void writePMT(struct tables *PIDs, FILE *outFile, struct tsfile_options *opts){
	int audio_stream_type = (opts->audio_stream_type == -1) ? AUDIO_TYPE_MPEG2 : opts->audio_stream_type;
	int video_stream_type = (opts->video_stream_type == -1) ? VIDEO_TYPE_H264 : opts->video_stream_type;

	// Gather information for PMT construction
	unsigned char stream_count = 0;
	for (unsigned int i = 0; i < 8192; i++) {
		//Count video stream PIDs (0xE0-0xEF)
		if (PIDs->type[i] >= 0xE0 && PIDs->type[i] <= 0xEF) {
			stream_count++;
		}
		//Count audio stream PIDs (0xC0-0xDF)
		else if (PIDs->type[i] >= 0xC0 && PIDs->type[i] <= 0xDF) {
			stream_count++;
		}
	}
	unsigned char PMT_size = 21 + stream_count * 5;

	uint8_t outBuf[TS_PACKET_SIZE];
	memset(outBuf, 0xFF, TS_PACKET_SIZE);

	// Fill PMT
	uint8_t PMT[TS_PACKET_SIZE - 4];
	memset(PMT, 0xFF, TS_PACKET_SIZE - 4);

	const uint8_t PMT_header[17] = {
		/** 0x0: Transport
