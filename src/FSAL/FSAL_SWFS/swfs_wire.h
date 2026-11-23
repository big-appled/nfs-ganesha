/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfs_wire.h - SeaweedFS NFS gateway stable file handle
 *
 * A SWFS wire handle is a fixed 36 byte value that is independent of the
 * gateway that issues it:
 *
 *   offset  size  field
 *   0       1     format version (SWFS_HANDLE_VERSION)
 *   1       1     flags (reserved, must be 0)
 *   2       16    cluster UUID
 *   18      16    object id
 *   34      2     reserved (must be 0)
 *
 * The object id is assigned by the SeaweedFS metadata layer and is unique
 * within a cluster and never reused, so the same file always maps to the
 * same handle on every gateway.
 */

#ifndef SWFS_WIRE_H
#define SWFS_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SWFS_HANDLE_VERSION 1
#define SWFS_HANDLE_SIZE 36
#define SWFS_OBJID_SIZE 16
#define SWFS_CLUSTER_UUID_SIZE 16

struct swfs_object_id {
	uint8_t bytes[SWFS_OBJID_SIZE];
};

bool swfs_object_id_is_zero(const struct swfs_object_id *id);

bool swfs_object_id_equal(const struct swfs_object_id *a,
			  const struct swfs_object_id *b);

/**
 * @brief Encode a SWFS wire handle
 *
 * @return number of bytes written, 0 if the buffer is too small
 */
size_t swfs_handle_encode(const struct swfs_object_id *id,
			  const uint8_t cluster[SWFS_CLUSTER_UUID_SIZE],
			  void *buf, size_t buflen);

/**
 * @brief Decode and validate a SWFS wire handle
 *
 * @return 0 on success, -ESTALE for an invalid or foreign handle
 */
int swfs_handle_decode(const void *buf, size_t len,
		       const uint8_t cluster[SWFS_CLUSTER_UUID_SIZE],
		       struct swfs_object_id *id);

/**
 * @brief Read the object id of an open object
 *
 * Accepts either the raw 16 byte value or its 32 character hex form, so the
 * SeaweedFS side may store whichever representation it prefers.
 *
 * @return 0 on success, -errno on failure
 */
int swfs_object_id_get(int fd, const char *xattr_name,
		       struct swfs_object_id *id);

int swfs_object_id_get_path(const char *path, const char *xattr_name,
			    struct swfs_object_id *id);

/**
 * @brief Build an object id from the inode number reported by st_ino
 *
 * SeaweedFS FUSE exposes a durable, cluster wide inode through stat(), so the
 * inode number is the primary source of the object id.
 *
 * @return 0 on success, -ENOENT when the inode number is unusable
 */
int swfs_object_id_from_ino(uint64_t ino, struct swfs_object_id *id);

void swfs_object_id_format(const struct swfs_object_id *id, char *out,
			   size_t outlen);

int swfs_object_id_parse(const char *hex, struct swfs_object_id *id);

#endif /* SWFS_WIRE_H */
