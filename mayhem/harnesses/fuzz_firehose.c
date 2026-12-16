/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Firehose protocol: firehose_run() over an op list built with the same
 * helpers the CLI verbs use (read/write/erase/sha256, by sector range and by
 * GPT partition name). Every device response comes from the fuzz input.
 * The first input byte selects which ops follow the configure op, the second
 * the storage type.
 */
#include "fuzz_common.h"

/*
 * gpt.c keeps the parsed GPT table in the file-statics gpt_partitions /
 * gpt_partitions_last and skips parsing once it is set; build.sh globalizes
 * both symbols so the table is freed and reset after every input. The layout
 * mirrors struct gpt_partition in src/gpt.c.
 */
struct fz_gpt_partition {
	const char *name;
	unsigned int partition;
	uint64_t start_sector;
	uint64_t num_sectors;
	struct fz_gpt_partition *next;
};
extern struct fz_gpt_partition *gpt_partitions;
extern struct fz_gpt_partition *gpt_partitions_last;

static void fz_gpt_reset(void)
{
	struct fz_gpt_partition *p = gpt_partitions, *next;

	for (; p; p = next) {
		next = p->next;
		free((void *)p->name);
		free(p);
	}
	gpt_partitions = NULL;
	gpt_partitions_last = NULL;
}

static const enum qdl_storage_type storages[] = {
	QDL_STORAGE_UFS, QDL_STORAGE_EMMC, QDL_STORAGE_NAND, QDL_STORAGE_SPINOR,
};

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	static const char payload[16384] = "qdl fuzz payload";

	(void)argc;
	(void)argv;
	fz_quiet();
	fz_mkdir();
	fz_eof_errno = -EIO;
	fz_write_file("write.bin", payload, sizeof(payload));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct qdl_device qdl;
	struct list_head ops;
	char rd[600], wr[600];
	uint8_t sel;
	enum qdl_storage_type storage;

	if (size < 2)
		return -1;
	sel = data[0];
	storage = storages[data[1] % (sizeof(storages) / sizeof(storages[0]))];
	data += 2;
	size -= 2;

	fz_path(rd, sizeof(rd), "read.bin");
	fz_path(wr, sizeof(wr), "write.bin");

	list_init(&ops);
	if (sel & 0x01)
		read_cmd_add(&ops, "0/0+2", rd);
	if (sel & 0x02)
		read_cmd_add(&ops, "0/boot_a", rd);
	if (sel & 0x04)
		sha256_cmd_add(&ops, "1/2+4");
	if (sel & 0x08)
		sha256_cmd_add(&ops, "0/system");
	if (sel & 0x10)
		erase_cmd_add(&ops, "0/3+1");
	if (sel & 0x20)
		erase_cmd_add(&ops, "0/userdata");
	if (sel & 0x40)
		program_cmd_add(&ops, "0/8", wr);
	if (sel & 0x80)
		program_cmd_add(&ops, "0/boot_b", wr);
	fz_ensure_configured(&ops, storage);

	fz_device_init(&qdl, data, size);
	firehose_run(&qdl, &ops);
	fz_device_fini(&qdl);
	firehose_free_ops(&ops);
	fz_gpt_reset();
	unlink(rd);
	return 0;
}
