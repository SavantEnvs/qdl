/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * `qdl flash <contents.xml>` and `qdl create-sahara-archive`: contents_load()
 * and contents_load_programmers() (src/contents.c, src/pathbuf.c) on the
 * input as contents.xml; loaded ops run on the dry-run simulator.
 */
#include "fuzz_common.h"
#include "contents.h"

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

	fz_write_file("contents.xml", data, size);
	fz_path(path, sizeof(path), "contents.xml");

	list_init(&ops);
	ret = contents_load(&ops, path, NULL, images, NULL);
	if (ret >= 0)
		fz_sim_run(&ops, QDL_STORAGE_UFS);
	firehose_free_ops(&ops);
	sahara_images_free(images, MAPPING_SZ);

	memset(images, 0, sizeof(images));
	contents_load_programmers(path, NULL, images);
	sahara_images_free(images, MAPPING_SZ);

	fz_wipe();
	return 0;
}
