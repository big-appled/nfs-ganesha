/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfs_resolver.h - object id to namespace path resolution
 *
 * The SWFS FSAL needs to turn an object id taken from a wire handle back into
 * a path inside the weed mount, because the actual I/O is still performed by
 * the regular FUSE mount.
 *
 * Resolution has two layers:
 *   1. a local cache, populated while this gateway is running;
 *   2. an optional resolver service (SWFS_ResolverURL) that owns the shared,
 *      persistent object id index for the whole cluster.
 *
 * The cache is never authoritative for existence: a miss means "ask the
 * resolver", and a resolver miss means ESTALE.  A stale cache entry is
 * detected by re-reading the object id of the resolved path after opening it.
 */

#ifndef SWFS_RESOLVER_H
#define SWFS_RESOLVER_H

#include <stdbool.h>
#include <stddef.h>

#include "swfs_wire.h"

void swfs_resolver_configure(const char *cluster_uuid_hex, const char *url,
			     bool verify_object_id);

void swfs_resolver_set_xattr(const char *xattr_name);

const uint8_t *swfs_resolver_cluster_uuid(void);

const char *swfs_resolver_xattr_name(void);

bool swfs_resolver_verify_object_id(void);

/**
 * @brief Record an object id -> relative path mapping in the local cache
 *
 * Relpaths are relative to the export root; the empty string denotes the
 * export root itself.
 *
 * @return 0 on success, -errno otherwise
 */
int swfs_resolver_remember(const struct swfs_object_id *id,
			   const char *relpath);

/**
 * @brief Forget a mapping, for instance after a rename or unlink
 */
void swfs_resolver_forget(const struct swfs_object_id *id);

/**
 * @brief Resolve an object id to a path relative to the export root
 *
 * @param[out] out     NUL terminated relative path
 * @param[in]  outlen  size of @a out, must be at least 2
 *
 * @return 0 on success, -ENOENT if the object is unknown (ESTALE),
 *         -EAGAIN if the resolver is temporarily unavailable (DELAY)
 */
int swfs_resolver_lookup(const struct swfs_object_id *id, char *out,
			 size_t outlen);

#endif /* SWFS_RESOLVER_H */
