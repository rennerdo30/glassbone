/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * gbctl: userspace control CLI for /dev/glassbone.
 */
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../include/glassbone_uapi.h"

static void usage(const char *prog)
{
	fprintf(stderr,
		"usage:\n"
		"  %s load <driver.sys> [name]\n"
		"  %s unload <driver-or-device-name>\n"
		"  %s list\n"
		"  %s ioctl <device-name> <hex-code> [payload-string]\n",
		prog, prog, prog, prog);
}

static int open_gb(void)
{
	int fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);

	if (fd < 0)
		perror("open " GLASSBONE_DEVICE_PATH);
	return fd;
}

static int cmd_load(int fd, const char *path, const char *custom_name)
{
	struct stat st;
	struct gb_load_driver req;
	FILE *fp;
	uint8_t *buf;
	char *path_copy;
	const char *name;
	int rc;

	if (stat(path, &st) != 0) {
		perror("stat");
		return 1;
	}
	if (st.st_size <= 0 || (uint64_t)st.st_size > GLASSBONE_MAX_IMAGE_SZ) {
		fprintf(stderr, "gbctl: invalid .sys size (%lld)\n", (long long)st.st_size);
		return 1;
	}

	buf = malloc((size_t)st.st_size);
	if (!buf) {
		perror("malloc");
		return 1;
	}

	fp = fopen(path, "rb");
	if (!fp) {
		perror("fopen");
		free(buf);
		return 1;
	}
	if (fread(buf, 1, (size_t)st.st_size, fp) != (size_t)st.st_size) {
		perror("fread");
		fclose(fp);
		free(buf);
		return 1;
	}
	fclose(fp);

	memset(&req, 0, sizeof(req));
	path_copy = strdup(path);
	name = custom_name ? custom_name : (path_copy ? basename(path_copy) : "driver.sys");
	snprintf(req.name, sizeof(req.name), "%s", name);
	free(path_copy);

	req.image_ptr = (uint64_t)(uintptr_t)buf;
	req.image_size = (uint32_t)st.st_size;

	rc = ioctl(fd, GLASSBONE_IOC_LOAD_DRIVER, &req);
	free(buf);

	if (rc < 0) {
		fprintf(stderr, "gbctl: load failed: %s (NTSTATUS=0x%08x)\n",
			strerror(errno), (uint32_t)req.nt_status);
		return 1;
	}

	printf("loaded driver #%u '%s' -> NTSTATUS=0x%08x device='%s'\n",
	       req.driver_id, req.name, (uint32_t)req.nt_status,
	       req.device_name[0] ? req.device_name : "(none)");
	return 0;
}

static int cmd_unload(int fd, const char *name)
{
	struct gb_unload_driver req;

	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "%s", name);

	if (ioctl(fd, GLASSBONE_IOC_UNLOAD_DRIVER, &req) < 0) {
		perror("gbctl unload");
		return 1;
	}

	printf("unloaded '%s'\n", name);
	return 0;
}

static int cmd_list(int fd)
{
	struct gb_list_drivers resp;
	uint32_t i;

	memset(&resp, 0, sizeof(resp));
	resp.count = GLASSBONE_MAX_DRIVERS;

	if (ioctl(fd, GLASSBONE_IOC_LIST_DRIVERS, &resp) < 0) {
		perror("gbctl list");
		return 1;
	}

	if (resp.count == 0) {
		printf("no Windows drivers loaded\n");
		return 0;
	}

	printf("%-4s %-20s %-26s %-18s %-8s %s\n",
	       "ID", "DRIVER", "NT DEVICE", "IMAGE BASE", "SIZE", "ALLOCS");
	for (i = 0; i < resp.count; i++) {
		const struct gb_driver_info *d = &resp.drivers[i];

		printf("%-4u %-20s %-26s 0x%016llx %-8u %u\n",
		       d->driver_id, d->name,
		       d->device_name[0] ? d->device_name : "-",
		       (unsigned long long)d->image_base,
		       d->image_size, d->alloc_count);
	}
	return 0;
}

static int cmd_ioctl(int fd, const char *device, const char *code_str, const char *payload)
{
	struct gb_device_ioctl req;
	char out_buf[4096];
	uint32_t code;

	code = (uint32_t)strtoul(code_str, NULL, 0);
	memset(&req, 0, sizeof(req));
	memset(out_buf, 0, sizeof(out_buf));

	snprintf(req.device_name, sizeof(req.device_name), "%s", device);
	req.ioctl_code = code;
	if (payload) {
		req.in_ptr = (uint64_t)(uintptr_t)payload;
		req.in_len = (uint32_t)strlen(payload) + 1;
	}
	req.out_ptr = (uint64_t)(uintptr_t)out_buf;
	req.out_len = sizeof(out_buf) - 1;

	if (ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, &req) < 0) {
		perror("gbctl ioctl");
		return 1;
	}

	printf("NTSTATUS=0x%08x bytes=%u\n", (uint32_t)req.nt_status, req.bytes_returned);
	if (req.bytes_returned > 0) {
		out_buf[req.bytes_returned] = '\0';
		printf("reply: %s\n", out_buf);
	}
	return 0;
}

int main(int argc, char **argv)
{
	int fd;
	int rc;

	if (argc < 2) {
		usage(argv[0]);
		return 2;
	}

	fd = open_gb();
	if (fd < 0)
		return 1;

	if (strcmp(argv[1], "load") == 0 && argc >= 3) {
		rc = cmd_load(fd, argv[2], argc >= 4 ? argv[3] : NULL);
	} else if (strcmp(argv[1], "unload") == 0 && argc >= 3) {
		rc = cmd_unload(fd, argv[2]);
	} else if (strcmp(argv[1], "list") == 0) {
		rc = cmd_list(fd);
	} else if (strcmp(argv[1], "ioctl") == 0 && argc >= 4) {
		rc = cmd_ioctl(fd, argv[2], argv[3], argc >= 5 ? argv[4] : NULL);
	} else {
		usage(argv[0]);
		rc = 2;
	}

	close(fd);
	return rc;
}
