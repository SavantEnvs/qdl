/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * `qdl --dry-run --disk-image out.img prog rawprogram0.xml <patch.xml>`:
 * the input is the patch XML. Ops are loaded as the CLI does, sized with
 * image_plan() (sector expressions such as NUM_DISK_SECTORS-N), written into
 * a disk image file through the simulator, and patched by image_patch()
 * (CRC32(...) and arithmetic value expressions), mirroring
 * qdl.c:qdl_image_setup().
 *
 * Images larger than 8 MiB are not created: the harness writes the whole
 * image file on every input, and the CLI equally refuses sizes the
 * operator did not allow for (--disk-size). Planning still runs on them.
 */
#include "fuzz_common.h"
#include "image.h"
#include "sim.h"

#define MAX_IMAGE (8u << 20)

static const char rawprogram[] =
	"<?xml version=\"1.0\" ?>\n<data>\n"
	"<program start_sector=\"0\" physical_partition_number=\"0\" file_sector_offset=\"0\" "
	"num_partition_sectors=\"6\" filename=\"gpt_main0.bin\" sparse=\"false\" "
	"SECTOR_SIZE_IN_BYTES=\"4096\" label=\"PrimaryGPT\"/>\n"
	"<program start_sector=\"6\" physical_partition_number=\"0\" file_sector_offset=\"0\" "
	"num_partition_sectors=\"16\" filename=\"efi.bin\" sparse=\"false\" "
	"SECTOR_SIZE_IN_BYTES=\"4096\" label=\"efi\"/>\n"
	"<program start_sector=\"NUM_DISK_SECTORS-5.\" physical_partition_number=\"0\" "
	"file_sector_offset=\"0\" num_partition_sectors=\"5\" filename=\"gpt_backup0.bin\" "
	"sparse=\"false\" SECTOR_SIZE_IN_BYTES=\"4096\" label=\"BackupGPT\"/>\n"
	"</data>\n";

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	static char blob[6 * 4096];

	(void)argc;
	(void)argv;
	for (size_t i = 0; i < sizeof(blob); i++)
		blob[i] = (char)(i * 7);
	fz_quiet();
	fz_mkdir();
	fz_chdir();
	fz_write_file("rawprogram0.xml", rawprogram, sizeof(rawprogram) - 1);
	fz_write_file("gpt_main0.bin", blob, sizeof(blob));
	fz_write_file("gpt_backup0.bin", blob, 5 * 4096);
	fz_write_file("efi.bin", blob, sizeof(blob));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct list_head incdirs;
	struct list_head ops;
	struct qdl_image *image;
	struct qdl_device *qdl;
	char prog[600], patch[600], img[600];
	unsigned int sector_size;
	uint64_t img_size;

	fz_write_file("patch0.xml", data, size);
	fz_path(prog, sizeof(prog), "rawprogram0.xml");
	fz_path(patch, sizeof(patch), "patch0.xml");
	fz_path(img, sizeof(img), "out.img");

	list_init(&ops);
	list_init(&incdirs);
	if (program_load(&ops, prog, false, false, NULL, &incdirs) < 0 ||
	    patch_load(&ops, patch) < 0)
		goto out;
	if (fz_ensure_configured(&ops, QDL_STORAGE_UFS))
		goto out;

	qdl = qdl_init(QDL_DEVICE_SIM);
	if (!qdl)
		goto out;
	if (image_plan(&ops, img, qdl->sector_size, &sector_size, &img_size) == 0 &&
	    img_size && img_size <= MAX_IMAGE) {
		image = image_create(img, img_size);
		if (image) {
			qdl->sector_size = sector_size;
			sim_set_image(qdl, image);
			if (qdl_open(qdl, NULL) == 0) {
				firehose_run(qdl, &ops);
				qdl_close(qdl);
			}
			image_close(image, false);
		}
	}
	qdl_deinit(qdl);
out:
	firehose_free_ops(&ops);
	unlink(img);
	return 0;
}
