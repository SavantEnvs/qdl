/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Firehose block-level API (include/qdl.h, used by the nbdkit plugin):
 * firehose_open() configure negotiation, firehose_getsize() (getstorageinfo
 * response parsing), firehose_pread()/firehose_pwrite() rawmode transfers and
 * firehose_reset(), all against device responses from the fuzz input.
 * The first byte picks the storage type and LUN.
 */
#include "fuzz_common.h"

static const enum qdl_storage_type storages[] = {
	QDL_STORAGE_UFS, QDL_STORAGE_EMMC, QDL_STORAGE_NAND, QDL_STORAGE_NVME,
};

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	fz_quiet();
	fz_eof_errno = -EIO;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static uint8_t buf[2 * 4096];
	struct qdl_device qdl;
	size_t ss = 0, ns = 0;
	uint8_t sel;
	int lun;

	if (size < 1)
		return -1;
	sel = data[0];
	lun = (sel >> 4) & 7;
	data++;
	size--;

	fz_device_init(&qdl, data, size);
	if (firehose_open(&qdl, storages[sel & 3]) == 0) {
		if (firehose_getsize(&qdl, lun, &ss, &ns) == 0 && ss && ss <= 4096) {
			firehose_pread(&qdl, lun, 0, buf, ss, sizeof(buf) / ss);
			firehose_pwrite(&qdl, lun, 1, buf, ss, 1);
		}
		firehose_reset(&qdl);
	}
	fz_device_fini(&qdl);
	return 0;
}
