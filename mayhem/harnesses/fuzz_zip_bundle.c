/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * `qdl flash <bundle.zip>`: a zip holding flashmap.json, the XML files it
 * names and the programmer. flashmap_load() opens the zip itself when the
 * file name is not *.json (src/file_zip.c, zip-backed reads in file.c and
 * flashmap.c/program.c); loaded ops run on the dry-run simulator.
 */
#include "fuzz_common.h"
#include "flashmap.h"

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
	struct sahara_image images[MAPPING_SZ] = {};
	struct list_head ops;
	char path[600];
	int ret;

	fz_write_file("bundle.zip", data, size);
	fz_path(path, sizeof(path), "bundle.zip");

	list_init(&ops);
	ret = flashmap_load(&ops, path, NULL, images, NULL);
	if (ret >= 0)
		fz_sim_run(&ops, QDL_STORAGE_UFS);
	firehose_free_ops(&ops);
	sahara_images_free(images, MAPPING_SZ);
	fz_wipe();
	return 0;
}
