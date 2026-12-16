/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Flash-description XML files given on the qdl command line
 * (rawprogram*.xml, patch*.xml, read XML, UFS provisioning XML): the input is
 * written to a file, typed with detect_type() and loaded with the matching
 * loader exactly as qdl.c:qdl_build_op_list() does, then the resulting ops
 * run against the dry-run simulator (`qdl --dry-run`).
 */
#include "fuzz_common.h"
#include "input_type.h"
#include "ufs.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	fz_quiet();
	fz_mkdir();
	fz_chdir();
	return 0;
}

/*
 * A <read filename="..."/> names the host file the read op writes, and
 * firehose_read_op() open()s it with O_CREAT|O_TRUNC. An absolute or "../"
 * name would land outside fz_dir, where fz_wipe() never removes it, so the
 * file would outlive the input. Where the read lands is the operator's
 * choice of output path, not parsed data: point every read op at a fixed
 * name in the scratch dir. Parsing and op execution are unchanged.
 */
static void fz_confine_reads(struct list_head *ops)
{
	struct firehose_op *op;

	list_for_each_entry(op, ops, node) {
		if (op->type != FIREHOSE_OP_READ || !op->filename)
			continue;
		free((void *)op->filename);
		op->filename = strdup("read.bin");
		if (!op->filename)
			abort();
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct ufs_provisioning ufs;
	struct list_head incdirs;
	struct list_head ops;
	struct qdl_device *qdl;
	char path[600];
	int type;
	int ret = -1;

	fz_write_file("input.xml", data, size);
	fz_path(path, sizeof(path), "input.xml");

	list_init(&ops);
	list_init(&incdirs);
	ufs_provisioning_init(&ufs);

	type = detect_type(path);
	switch (type) {
	case QDL_FILE_PATCH:
		ret = patch_load(&ops, path);
		break;
	case QDL_FILE_PROGRAM:
		ret = program_load(&ops, path, false, true, NULL, &incdirs);
		break;
	case QDL_FILE_READ:
		ret = read_op_load(&ops, path, &incdirs);
		if (ret >= 0)
			fz_confine_reads(&ops);
		break;
	case QDL_FILE_UFS:
		ret = ufs_load(&ufs, path, false);
		if (ret >= 0 && ufs_need_provisioning(&ufs)) {
			qdl = qdl_init(QDL_DEVICE_SIM);
			if (qdl) {
				if (qdl_open(qdl, NULL) == 0) {
					firehose_provision(qdl, &ufs, true);
					qdl_close(qdl);
				}
				qdl_deinit(qdl);
			}
		}
		ret = -1;
		break;
	default:
		break;
	}

	if (ret >= 0)
		fz_sim_run(&ops, QDL_STORAGE_UFS);

	firehose_free_ops(&ops);
	ufs_provisioning_cleanup(&ufs);
	fz_wipe();
	return 0;
}
