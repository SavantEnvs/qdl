/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Sahara flashing protocol: sahara_run() with programmer images, driven by
 * device->host packets from the fuzz input (see fuzz_common.h framing).
 */
#include "fuzz_common.h"

static uint8_t prog[8192];
static struct sahara_image images[MAPPING_SZ];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	fz_quiet();
	for (size_t i = 0; i < sizeof(prog); i++)
		prog[i] = (uint8_t)i;
	images[SAHARA_ID_EHOSTDL_IMG].name = "prog_firehose_ddr.elf";
	images[SAHARA_ID_EHOSTDL_IMG].ptr = prog;
	images[SAHARA_ID_EHOSTDL_IMG].len = sizeof(prog);
	images[1].name = "xbl.elf";
	images[1].ptr = prog;
	images[1].len = 4096;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct qdl_device qdl;

	fz_device_init(&qdl, data, size);
	sahara_run(&qdl, images, NULL, NULL);
	fz_device_fini(&qdl);
	return 0;
}
