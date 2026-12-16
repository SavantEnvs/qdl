/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Sahara memory-debug (ramdump) mode: sahara_run() with a ramdump directory,
 * as `qdl ramdump` does. The device supplies the region table and the region
 * contents; files it names are written into a scratch dir wiped per input.
 */
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	fz_quiet();
	fz_mkdir();
	fz_chdir();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct qdl_device qdl;
	const char *filter = NULL;

	/* First byte selects whether a region filter is applied. */
	if (size && (data[0] & 1))
		filter = "DDR*,*.BIN";
	if (size) {
		data++;
		size--;
	}
	fz_device_init(&qdl, data, size);
	sahara_run(&qdl, NULL, fz_dir, filter);
	fz_device_fini(&qdl);
	fz_wipe();
	return 0;
}
