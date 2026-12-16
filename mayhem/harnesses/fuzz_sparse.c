/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Android sparse images referenced from a rawprogram XML (sparse="true"):
 * program_load() expands the input image's chunks (src/sparse.c,
 * program.c:program_load_sparse) and the ops are streamed to the dry-run
 * simulator.
 */
#include "fuzz_common.h"

static const char rawprogram[] =
	"<?xml version=\"1.0\" ?>\n<data>\n"
	"<program start_sector=\"64\" physical_partition_number=\"0\" file_sector_offset=\"0\" "
	"num_partition_sectors=\"65536\" filename=\"sparse.img\" sparse=\"true\" "
	"SECTOR_SIZE_IN_BYTES=\"4096\" label=\"system\"/>\n"
	"</data>\n";

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	fz_quiet();
	fz_mkdir();
	fz_chdir();
	fz_write_file("rawprogram0.xml", rawprogram, sizeof(rawprogram) - 1);
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct list_head incdirs;
	struct list_head ops;
	char path[600];
	int ret;

	fz_write_file("sparse.img", data, size);
	fz_path(path, sizeof(path), "rawprogram0.xml");

	list_init(&ops);
	list_init(&incdirs);
	ret = program_load(&ops, path, false, false, NULL, &incdirs);
	if (ret >= 0)
		fz_sim_run(&ops, QDL_STORAGE_UFS);
	firehose_free_ops(&ops);
	return 0;
}
