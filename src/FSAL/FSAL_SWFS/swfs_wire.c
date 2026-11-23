/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfs_wire.c - SeaweedFS NFS gateway stable file handle
 */

#include "config.h"

#include <errno.h>
#include <string.h>
#include <sys/types.h>
#include <sys/xattr.h>

#include "swfs_wire.h"

#define SWFS_OFF_VERSION 0
#define SWFS_OFF_FLAGS 1
#define SWFS_OFF_CLUSTER 2
#define SWFS_OFF_OBJECT 18
#define SWFS_OFF_RESERVED 34

bool swfs_object_id_is_zero(const struct swfs_object_id *id)
{
	size_t i;

	for (i = 0; i < SWFS_OBJID_SIZE; i++) {
		if (id->bytes[i] != 0)
			return false;
	}
	return true;
}

bool swfs_object_id_equal(const struct swfs_object_id *a,
			  const struct swfs_object_id *b)
{
	return memcmp(a->bytes, b->bytes, SWFS_OBJID_SIZE) == 0;
}

int swfs_object_id_from_ino(uint64_t ino, struct swfs_object_id *id)
{
	int i;

	if (ino == 0)
		return -ENOENT;

	memset(id, 0, sizeof(*id));

	/* Big endian in the low 8 bytes keeps handles readable in traces. */
	for (i = 0; i < 8; i++)
		id->bytes[SWFS_OBJID_SIZE - 1 - i] = (ino >> (8 * i)) & 0xff;

	return 0;
}

size_t swfs_handle_encode(const struct swfs_object_id *id,
			  const uint8_t cluster[SWFS_CLUSTER_UUID_SIZE],
			  void *buf, size_t buflen)
{
	uint8_t *out = buf;

	if (buf == NULL || buflen < SWFS_HANDLE_SIZE)
		return 0;

	memset(out, 0, SWFS_HANDLE_SIZE);
	out[SWFS_OFF_VERSION] = SWFS_HANDLE_VERSION;
	out[SWFS_OFF_FLAGS] = 0;
	memcpy(out + SWFS_OFF_CLUSTER, cluster, SWFS_CLUSTER_UUID_SIZE);
	memcpy(out + SWFS_OFF_OBJECT, id->bytes, SWFS_OBJID_SIZE);

	return SWFS_HANDLE_SIZE;
}

int swfs_handle_decode(const void *buf, size_t len,
		       const uint8_t cluster[SWFS_CLUSTER_UUID_SIZE],
		       struct swfs_object_id *id)
{
	const uint8_t *in = buf;

	if (buf == NULL || len != SWFS_HANDLE_SIZE)
		return -ESTALE;

	if (in[SWFS_OFF_VERSION] != SWFS_HANDLE_VERSION)
		return -ESTALE;

	if (in[SWFS_OFF_FLAGS] != 0 || in[SWFS_OFF_RESERVED] != 0 ||
	    in[SWFS_OFF_RESERVED + 1] != 0)
		return -ESTALE;

	/* A handle from another cluster must never be resolved locally. */
	if (memcmp(in + SWFS_OFF_CLUSTER, cluster, SWFS_CLUSTER_UUID_SIZE) != 0)
		return -ESTALE;

	memcpy(id->bytes, in + SWFS_OFF_OBJECT, SWFS_OBJID_SIZE);

	return 0;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

int swfs_object_id_parse(const char *hex, struct swfs_object_id *id)
{
	size_t i;

	if (hex == NULL || strlen(hex) != SWFS_OBJID_SIZE * 2)
		return -EINVAL;

	for (i = 0; i < SWFS_OBJID_SIZE; i++) {
		int hi = hexval(hex[i * 2]);
		int lo = hexval(hex[i * 2 + 1]);

		if (hi < 0 || lo < 0)
			return -EINVAL;
		id->bytes[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

void swfs_object_id_format(const struct swfs_object_id *id, char *out,
			   size_t outlen)
{
	static const char digits[] = "0123456789abcdef";
	size_t i;

	if (out == NULL || outlen < SWFS_OBJID_SIZE * 2 + 1)
		return;

	for (i = 0; i < SWFS_OBJID_SIZE; i++) {
		out[i * 2] = digits[id->bytes[i] >> 4];
		out[i * 2 + 1] = digits[id->bytes[i] & 0x0f];
	}
	out[SWFS_OBJID_SIZE * 2] = '\0';
}

int swfs_object_id_get(int fd, const char *xattr_name,
		       struct swfs_object_id *id)
{
	char buf[SWFS_OBJID_SIZE * 2 + 1];
	ssize_t len;

	if (fd < 0 || xattr_name == NULL)
		return -EINVAL;

	memset(buf, 0, sizeof(buf));
	len = fgetxattr(fd, xattr_name, buf, sizeof(buf) - 1);
	if (len < 0)
		return -errno;

	if (len == SWFS_OBJID_SIZE) {
		memcpy(id->bytes, buf, SWFS_OBJID_SIZE);
		return 0;
	}

	if (len == SWFS_OBJID_SIZE * 2) {
		buf[len] = '\0';
		return swfs_object_id_parse(buf, id);
	}

	return -EINVAL;
}

int swfs_object_id_get_path(const char *path, const char *xattr_name,
			    struct swfs_object_id *id)
{
	char buf[SWFS_OBJID_SIZE * 2 + 1];
	ssize_t len;

	if (path == NULL || xattr_name == NULL)
		return -EINVAL;

	memset(buf, 0, sizeof(buf));
	len = lgetxattr(path, xattr_name, buf, sizeof(buf) - 1);
	if (len < 0)
		return -errno;

	if (len == SWFS_OBJID_SIZE) {
		memcpy(id->bytes, buf, SWFS_OBJID_SIZE);
		return 0;
	}

	if (len == SWFS_OBJID_SIZE * 2) {
		buf[len] = '\0';
		return swfs_object_id_parse(buf, id);
	}

	return -EINVAL;
}
