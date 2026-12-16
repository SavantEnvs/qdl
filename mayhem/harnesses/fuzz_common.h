/* SPDX-License-Identifier: BSD-3-Clause */
/* Shared helpers for the qdl fuzz harnesses (mayhem integration). */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "qdl.h"
#include "firehose.h"
#include "ux.h"

/* qdl_debug lives in src/qdl.c next to main(), which the harnesses don't link. */
bool qdl_debug;

/*
 * Fake device transport: the fuzz input is a sequence of device->host
 * transfers, each a 2-byte little-endian length followed by that many bytes.
 * Once the input is exhausted every read times out, which is what the USB
 * backend does when the device goes quiet. Host->device writes are accepted
 * and discarded.
 */
static const uint8_t *fz_data;
static size_t fz_size, fz_off;
/*
 * What a read returns once the input is exhausted. Sahara treats a timeout
 * as "device went quiet"; firehose_read() instead busy-waits on the wall
 * clock while reads time out, so the Firehose harnesses end the session with
 * -EIO (device gone), which firehose_read() handles without waiting.
 */
static int fz_eof_errno = -ETIMEDOUT;

static int fz_read(struct qdl_device *qdl, void *buf, size_t len, unsigned int timeout)
{
	size_t n;

	(void)qdl;
	(void)timeout;
	if (fz_size - fz_off < 2)
		return fz_eof_errno;
	n = fz_data[fz_off] | (fz_data[fz_off + 1] << 8);
	fz_off += 2;
	if (n > fz_size - fz_off)
		n = fz_size - fz_off;
	if (n > len)
		n = len;
	memcpy(buf, fz_data + fz_off, n);
	fz_off += n;
	return (int)n;
}

static int fz_write(struct qdl_device *qdl, const void *buf, size_t nbytes, unsigned int timeout)
{
	(void)qdl;
	(void)buf;
	(void)timeout;
	return (int)nbytes;
}

static void fz_set_out_chunk_size(struct qdl_device *qdl, long size)
{
	(void)qdl;
	(void)size;
}

static void fz_device_init(struct qdl_device *qdl, const uint8_t *data, size_t size)
{
	memset(qdl, 0, sizeof(*qdl));
	qdl->dev_type = QDL_DEVICE_USB;
	qdl->read = fz_read;
	qdl->write = fz_write;
	qdl->set_out_chunk_size = fz_set_out_chunk_size;
	fz_data = data;
	fz_size = size;
	fz_off = 0;
}

static void fz_device_fini(struct qdl_device *qdl)
{
	free(qdl->pending_buf);
	qdl->pending_buf = NULL;
}

/* Per-process scratch directory under $TMPDIR (default /tmp). */
static char fz_dir[512];

static void fz_mkdir(void)
{
	const char *t = getenv("TMPDIR");

	snprintf(fz_dir, sizeof(fz_dir), "%s/qdlfuzz.XXXXXX", t && *t ? t : "/tmp");
	if (!mkdtemp(fz_dir))
		abort();
}

/*
 * Make the scratch dir the cwd: read ops and loaders resolve relative file
 * names (e.g. a <read filename="gpt.bin"/>) against it, so their output
 * lands in the dir fz_wipe() empties per input.
 */
static void fz_chdir(void)
{
	if (chdir(fz_dir))
		abort();
}

static int fz_rm_cb(const char *p, const struct stat *sb, int flag, struct FTW *ftw)
{
	(void)sb;
	(void)flag;
	if (ftw->level > 0)
		remove(p);
	return 0;
}

/* Empty the scratch dir (keeps the dir itself). */
static void fz_wipe(void)
{
	nftw(fz_dir, fz_rm_cb, 16, FTW_DEPTH | FTW_PHYS);
}

static void fz_path(char *out, size_t outsz, const char *name)
{
	snprintf(out, outsz, "%s/%s", fz_dir, name);
}

static void fz_write_file(const char *name, const void *data, size_t size)
{
	char p[600];
	FILE *f;

	fz_path(p, sizeof(p), name);
	f = fopen(p, "wb");
	if (!f)
		abort();
	if (size && fwrite(data, 1, size, f) != size)
		abort();
	fclose(f);
}

static void fz_quiet(void)
{
	ux_set_quiet(true);
}

/* Mirror of qdl.c:qdl_ensure_configured() (static there). */
static int fz_ensure_configured(struct list_head *ops, enum qdl_storage_type storage)
{
	struct firehose_op *op;

	if (!list_empty(ops)) {
		op = list_entry_first(ops, struct firehose_op, node);
		if (op->type == FIREHOSE_OP_CONFIGURE)
			return 0;
	}
	op = firehose_alloc_op(FIREHOSE_OP_CONFIGURE);
	if (!op)
		return -1;
	op->storage_type = storage;
	list_prepend(ops, &op->node);
	return 0;
}

/* Run the op list against the dry-run simulator, as `qdl --dry-run` does. */
static void fz_sim_run(struct list_head *ops, enum qdl_storage_type storage)
{
	struct qdl_device *qdl;

	if (list_empty(ops))
		return;
	if (fz_ensure_configured(ops, storage))
		return;
	qdl = qdl_init(QDL_DEVICE_SIM);
	if (!qdl)
		return;
	if (qdl_open(qdl, NULL) == 0) {
		firehose_run(qdl, ops);
		qdl_close(qdl);
	}
	qdl_deinit(qdl);
}

#endif
