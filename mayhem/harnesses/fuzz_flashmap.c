/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * `qdl flash <flashmap.json>`: flashmap_load() (src/json.c parser +
 * src/flashmap.c) on the input as flashmap.json, in a directory holding the
 * rawprogram/patch XML and programmer files it may name, then the resulting
 * ops run on the dry-run simulator.
 */
#include "fuzz_common.h"
#include "flashmap.h"

static const char rawprogram[] =
	"<?xml version=\"1.0\" ?>\n<data>\n"
	"<program start_sector=\"6\" physical_partition_number=\"0\" file_sector_offset=\"0\" "
	"num_partition_sectors=\"2\" filename=\"efi.bin\" sparse=\"false\" "
	"SECTOR_SIZE_IN_BYTES=\"4096\" label=\"efi\"/>\n"
	"<program start_sector=\"8\" physical_partition_number=\"0\" file_sector_offset=\"0\" "
	"num_partition_sectors=\"0\" filename=\"\" SECTOR_SIZE_IN_BYTES=\"4096\" label=\"zero\"/>\n"
	"</data>\n";
static const char patch[] =
	"<?xml version=\"1.0\" ?>\n<patches>\n"
	"<patch SECTOR_SIZE_IN_BYTES=\"4096\" byte_offset=\"16\" filename=\"DISK\" "
	"physical_partition_number=\"0\" size_in_bytes=\"4\" start_sector=\"1\" "
	"value=\"CRC32(2,4096)\" what=\"Update CRC\"/>\n</patches>\n";

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	static const char blob[8192] = "\x7f" "ELF";

	(void)argc;
	(void)argv;
	fz_quiet();
	fz_mkdir();
	fz_chdir();
	fz_write_file("rawprogram0.xml", rawprogram, sizeof(rawprogram) - 1);
	fz_write_file("rawprogram1.xml", rawprogram, sizeof(rawprogram) - 1);
	fz_write_file("patch0.xml", patch, sizeof(patch) - 1);
	fz_write_file("patch1.xml", patch, sizeof(patch) - 1);
	fz_write_file("prog_firehose_ddr.elf", blob, sizeof(blob));
	fz_write_file("efi.bin", blob, sizeof(blob));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct sahara_image images[MAPPING_SZ] = {};
	struct list_head ops;
	char path[600];
	int ret;

	fz_write_file("flashmap.json", data, size);
	fz_path(path, sizeof(path), "flashmap.json");

	list_init(&ops);
	ret = flashmap_load(&ops, path, NULL, images, NULL);
	if (ret >= 0)
		fz_sim_run(&ops, QDL_STORAGE_UFS);
	firehose_free_ops(&ops);
	sahara_images_free(images, MAPPING_SZ);
	unlink(path);
	return 0;
}
