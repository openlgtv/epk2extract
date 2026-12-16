/**
 * Copyright 2016 Smx <smxdev4@gmail.com>
 * All right reserved
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "main.h"
#include "config.h"
#include "mfile.h"
#include "epk3.h"
#include "util.h"
#include "util_crypto.h"

/*
 * Check for epk3 files with an additional heading signature (whole file signature?)
 */
int compare_epk3_new_header(uint8_t *header, size_t headerSize){
    if (headerSize < SIGNATURE_SIZE + sizeof(EPK_V3_HEADER_T))
        return 0;

    EPK_V3_HEADER_T *hdr = (EPK_V3_HEADER_T *)(header + SIGNATURE_SIZE);
    return memcmp(hdr->epkMagic, EPK3_MAGIC, sizeof(hdr->epkMagic)) == 0;
}

/*
 * Checks if the given data is an EPK3 header
 */
int compare_epk3_header(uint8_t *header, size_t headerSize){
    if (headerSize < sizeof(EPK_V3_HEADER_T))
        return 0;

    EPK_V3_HEADER_T *hdr = (EPK_V3_HEADER_T *)header;

    return memcmp(hdr->epkMagic, EPK3_MAGIC, sizeof(hdr->epkMagic)) == 0;
}

MFILE *isFileEPK3(const char *epk_file) {
	setKeyFile_LG();
	MFILE *file = mopen(epk_file, O_RDONLY);
	if (!file) {
		err_exit("Can't open file %s\n\n", epk_file);
	}

	struct epk3_structure *epk3 = mdata(file, struct epk3_structure);
	struct epk3_head_structure *head = &(epk3->head);

	if(msize(file) < 0 || (uintmax_t)msize(file) < sizeof(*epk3)){
		goto checkFail;
	}

	// check if the epk magic is present (decrypted)
	if(compare_epk3_header((uint8_t *)&(head->epkHeader), sizeof(EPK_V3_HEADER_T))){
		goto checkOk;
	}

	if(isEpkVersionString(head->platformVersion) && isEpkVersionString(head->sdkVersion))
		goto checkOk;


	checkFail:
		mclose(file);
		return NULL;

	checkOk:
		printf("[EPK3] Platform Version: %.*s\n", (int)sizeof(head->platformVersion), head->platformVersion);
		printf("[EPK3] SDK Version: %.*s\n", (int)sizeof(head->sdkVersion), head->sdkVersion);
		return file;
}

void extractEPK3(MFILE *epk, FILE_TYPE_T epkType, config_opts_t *config_opts){

	epk3_union *epk3 = mdata(epk, epk3_union);

	size_t headerSize, signed_size, sigSize, extraSegmentSize;
	SIG_TYPE_T sigType;
	{
		switch(epkType){
			case EPK_V3:
				headerSize = sizeof(EPK_V3_HEADER_T);
				signed_size = (
					sizeof(epk3->old.head.epkHeader) +
					sizeof(epk3->old.head.crc32Info) +
					sizeof(epk3->old.head.reserved)
				);
				sigType = SIG_SHA1;
				sigSize = SIGNATURE_SIZE;
				extraSegmentSize = 0;
				break;
			case EPK_V3_NEW:
				headerSize = sizeof(EPK_V3_NEW_HEADER_T);
				signed_size = headerSize;
				sigType = SIG_SHA256;
				sigSize = SIGNATURE_SIZE_NEW;
				/* each segment has an index value */
				extraSegmentSize = sizeof(uint32_t);
				break;
			default:
				err_exit("Unsupported EPK3 variant\n");
		}
	}

	EPK_V3_HEADER_UNION *epkHeader;

	if (epkType == EPK_V3_NEW) {
		epkHeader = (EPK_V3_HEADER_UNION *) &(epk3->new.head.epkHeader);
	} else {
		epkHeader = (EPK_V3_HEADER_UNION *) &(epk3->old.head.epkHeader);
	}

	if(config_opts->enableSignatureChecking)
	{
		wrap_verifyimage(
			epk3->old.head.signature,	/* same offset in old/new */
			epkHeader,
			signed_size,
			config_opts->config_dir,
			sigType
		);
	}

	int result = wrap_decryptimage(
		epkHeader,
		headerSize,
		epkHeader,
		config_opts->dest_dir,
		EPK_V3,
		NULL
	);

	if(result < 0){
		return;
	}

	size_t pak_signed_size;
	PAK_V3_LISTHEADER_UNION *packageInfo;

	PAK_V3_HEADER_T *pak;

	void *sigPtr;

	switch(epkType){
		case EPK_V3:
			pak_signed_size = epkHeader->old.packageInfoSize;
			packageInfo = (PAK_V3_LISTHEADER_UNION *) &(epk3->old.packageInfo);
			pak = &(packageInfo->old.packages[0]);
			sigPtr = epk3->old.packageInfo_signature;
			break;
		case EPK_V3_NEW:
			pak_signed_size = epkHeader->new.packageInfoSize;
			packageInfo = (PAK_V3_LISTHEADER_UNION *) &(epk3->new.packageInfo);
			pak = &(packageInfo->new.packages[0]);
			sigPtr = epk3->new.packageInfo_signature;
			break;
	}

	if(config_opts->enableSignatureChecking){
		wrap_verifyimage(
			sigPtr,
			packageInfo,
			pak_signed_size,
			config_opts->config_dir,
			sigType
		);
	}

	printf("\nFirmware info\n");
	printf("-------------\n");
	printf("Firmware magic: %.*s\n", 4, epkHeader->old.epkMagic);
	printf("Firmware otaID: %s\n", epkHeader->old.otaId);
	printf("Firmware version: " EPK_VERSION_FORMAT "\n",
		epkHeader->old.epkVersion[3],
		epkHeader->old.epkVersion[2],
		epkHeader->old.epkVersion[1],
		epkHeader->old.epkVersion[0]
	);
	printf("packageInfoSize: %d\n", epkHeader->old.packageInfoSize);
	printf("bChunked: %d\n", epkHeader->old.bChunked);

	if(epkType == EPK_V3_NEW){
		printf("EncryptType: %.*s\n",
        (int)sizeof(epkHeader->new.encryptType),
        epkHeader->new.encryptType);
		printf("UpdateType:  %.*s\n",
        (int)sizeof(epkHeader->new.updateType),
        epkHeader->new.updateType);
		printf("unknown: %02hhx %02hhx %02hhx\n", epkHeader->new.gap[0], epkHeader->new.gap[1], epkHeader->new.gap[2]);
		printf("updatePlatformVersion: %f\n", epkHeader->new.updatePlatformVersion);
		printf("compatibleMinimumVersion: %f\n", epkHeader->new.compatibleMinimumVersion);
		printf("needToCheckCompatibleVersion: %d\n", epkHeader->new.needToCheckCompatibleVersion);
    	}

	if (config_opts->signatureOnly)
		return;

	char *fwVersion;
	if (asprintf(&fwVersion, EPK_VERSION_FORMAT "-%s",
        epkHeader->old.epkVersion[3],
        epkHeader->old.epkVersion[2],
        epkHeader->old.epkVersion[1],
        epkHeader->old.epkVersion[0],
        epkHeader->old.otaId
    ) < 0) {
    perror("asprintf");
    return;
	}

	asprintf_inplace(&config_opts->dest_dir, "%s/%s", config_opts->dest_dir, fwVersion);

	createFolder(config_opts->dest_dir);
	free(fwVersion);

	printf("---- begin ----\n");


	/* Decrypt packageInfo */
	result = wrap_decryptimage(
		packageInfo,
		epkHeader->old.packageInfoSize,
		packageInfo,
		config_opts->dest_dir,
		RAW,
		NULL
	);

	if(result < 0){
		return;
	}

	if(epkType == EPK_V3_NEW){
		if(packageInfo->new.pakInfoMagic != epkHeader->new.pakInfoMagic){
			printf("pakInfoMagic mismatch! (expected: %04X, actual: %04X)\n",
					epkHeader->new.pakInfoMagic,
					packageInfo->new.pakInfoMagic
			);
			return;
		}
	}

	uintptr_t dataPtr = (uintptr_t)packageInfo;

	dataPtr += epkHeader->old.packageInfoSize;

	int packageInfoCount;

	switch(epkType){
		case EPK_V3:
			packageInfoCount = packageInfo->old.packageInfoCount;
			break;
		case EPK_V3_NEW:
			packageInfoCount = packageInfo->new.packageInfoCount;
			break;
	}

	for(uint i = 0; i<packageInfoCount;){
		if(pak->packageInfoSize != sizeof(*pak)){
			printf("Warning: Unexpected packageInfoSize '%d', expected '%zu'\n",
        pak->packageInfoSize, sizeof(*pak));
		}

		printf("\nPAK '%s' contains %d segment(s), size %d bytes:\n",
			pak->packageName,
			pak->segmentInfo.segmentCount,
			pak->packageSize
		);

		char *pakFileName;
		if (asprintf(&pakFileName, "%s/%s.pak",
        config_opts->dest_dir,
        pak->packageName) < 0) {
    	perror("asprintf");
    	return;
		}
		MFILE *pakFile = mfopen(pakFileName, "w+");
		if(!pakFile){
			err_exit("Cannot open '%s' for writing\n", pakFileName);
		}
		mfile_map(pakFile, pak->packageSize);
		printf("Saving partition (%s) to file %s\n", pak->packageName, pakFileName);


		PACKAGE_SEGMENT_INFO_T segmentInfo = pak->segmentInfo;
		uint segNo;
		for(segNo = segmentInfo.segmentIndex;
			segNo < segmentInfo.segmentCount;
			segNo++, pak++, i++
		){
			dataPtr += sigSize;

			if(config_opts->enableSignatureChecking)
			{
				wrap_verifyimage(
					(void *)(dataPtr - sigSize),
					(void *)dataPtr,
					pak->segmentInfo.segmentSize + extraSegmentSize,
					config_opts->config_dir,
					sigType
				);
			}


			printf("  segment #%u (name='%s', version='%s', offset='0x%lx', size='%u bytes')\n",
				segNo + 1,
				pak->packageName,
				pak->packageVersion,
				moff(epk, dataPtr),
				pak->segmentInfo.segmentSize
			);

			result = wrap_decryptimage(
				(void *)dataPtr,
				pak->segmentInfo.segmentSize,
				(void *)dataPtr,
				config_opts->dest_dir,
				RAW,
				NULL
			);

			if(result < 0){
				return;
			}

			if(epkType == EPK_V3_NEW){
				uint32_t decryptedSegmentIndex = *(uint32_t *)dataPtr;
				if(decryptedSegmentIndex != i){
					printf("Warning: Decrypted segment doesn't match expected index! (index: %d, expected: %d)\n",
							decryptedSegmentIndex, i
					);
				}
				mwrite(dataPtr + 4, pak->segmentInfo.segmentSize, 1, pakFile);
			} else {
				mwrite(dataPtr, pak->segmentInfo.segmentSize, 1, pakFile);
			}

			dataPtr += pak->segmentInfo.segmentSize;

			/* for segment index in new EPK3 */
			dataPtr += extraSegmentSize;
		}

		mclose(pakFile);
		handle_file(pakFileName, config_opts);
		free(pakFileName);
	}
}

