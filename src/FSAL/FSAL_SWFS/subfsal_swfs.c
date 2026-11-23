// SPDX-License-Identifier: LGPL-3.0-or-later
/*
 * subfsal_swfs.c - SeaweedFS NFS gateway sub-FSAL
 *
 * SWFS reuses the whole VFS object model and data path (everything still goes
 * through the regular weed mount), but replaces the two handle related pieces:
 *
 *   - the wire handle, which must be a stable object id shared by all gateways
 *     instead of a kernel file handle that is only valid on one node;
 *   - the wire -> host conversion, which resolves an object id to a path,
 *     opens it, and re-verifies its identity before trusting it.
 *
 * Every other operation keeps the VFS behaviour.
 */

#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fsal.h"
#include "FSAL/fsal_init.h"
#include "fsal_convert.h"
#include "fsal_handle_syscalls.h"
#include "vfs_methods.h"
#include "subfsal.h"
#include "vfs/attrs.h"
#include "swfs_wire.h"
#include "swfs_resolver.h"

/* Export parameters.  This block is loaded by the shared VFS export code, so
 * it must describe exactly the same items as the VFS one.
 */
static struct config_item_list fsid_types[] = {
	CONFIG_LIST_TOK("None", FSID_NO_TYPE),
	CONFIG_LIST_TOK("One64", FSID_ONE_UINT64),
	CONFIG_LIST_TOK("Major64", FSID_MAJOR_64),
	CONFIG_LIST_TOK("Two64", FSID_TWO_UINT64),
	CONFIG_LIST_TOK("uuid", FSID_TWO_UINT64),
	CONFIG_LIST_TOK("Two32", FSID_TWO_UINT32),
	CONFIG_LIST_TOK("Dev", FSID_DEVICE),
	CONFIG_LIST_TOK("Device", FSID_DEVICE),
	CONFIG_LIST_EOL
};

static struct config_item export_params[] = {
	CONF_ITEM_NOOP("name"),
	CONF_ITEM_TOKEN("fsid_type", FSID_NO_TYPE, fsid_types, vfs_fsal_export,
			fsid_type),
	CONF_ITEM_BOOL("async_hsm_restore", true, vfs_fsal_export,
		       async_hsm_restore),
	CONFIG_EOL
};

static struct config_block export_param_block = {
	.dbus_interface_name = "org.ganesha.nfsd.config.fsal.swfs-export%d",
	.blk_desc.name = "FSAL",
	.blk_desc.type = CONFIG_BLOCK,
	.blk_desc.u.blk.init = noop_conf_init,
	.blk_desc.u.blk.params = export_params,
	.blk_desc.u.blk.commit = noop_conf_commit,
	.mem_comp = MEM_COMP_EXPORT
};

struct config_block *vfs_sub_export_param = &export_param_block;

/* The first milestone supports a single export. */
static char swfs_export_path[PATH_MAX];
static int swfs_root_fd = -1;

static fsal_status_t swfs_handle_to_wire(const struct fsal_obj_handle *obj_hdl,
					 fsal_digesttype_t output_type,
					 struct gsh_buffdesc *fh_desc);

static fsal_status_t swfs_wire_to_host(struct fsal_export *exp_hdl,
				       fsal_digesttype_t in_type,
				       struct gsh_buffdesc *fh_desc, int flags);

static bool swfs_is_export_root(int fd);

static struct vfs_subfsal_obj_ops swfs_obj_subops = {
	.getattrs = vfs_sub_getattrs,
	.setattrs = vfs_sub_setattrs,
	.handle_to_wire = swfs_handle_to_wire,
};

static struct vfs_subfsal_export_ops swfs_export_subops = {
	.wire_to_host = swfs_wire_to_host,
};

void vfs_sub_fini(struct vfs_fsal_export *myself)
{
	if (swfs_root_fd >= 0) {
		close(swfs_root_fd);
		swfs_root_fd = -1;
	}
}

void vfs_sub_init_export_ops(struct vfs_fsal_export *myself,
			     const char *export_path)
{
	snprintf(swfs_export_path, sizeof(swfs_export_path), "%s",
		 export_path != NULL ? export_path : "");

	myself->sub_exp_ops = &swfs_export_subops;

	LogMajor(COMPONENT_FSAL, "SWFS: export ops installed for %s",
		 swfs_export_path);

	if (swfs_root_fd < 0 && swfs_export_path[0] == '/') {
		swfs_root_fd = open(swfs_export_path,
				    O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (swfs_root_fd < 0)
			LogMajor(COMPONENT_FSAL,
				 "SWFS: cannot open export root %s: %s",
				 swfs_export_path, strerror(errno));
	}

	myself->sub_exp_ops = &swfs_export_subops;
}

int vfs_sub_init_export(struct vfs_fsal_export *myself)
{
	return 0;
}

struct vfs_fsal_obj_handle *vfs_sub_alloc_handle(void)
{
	struct vfs_fsal_obj_handle *hdl;

	hdl = gsh_calloc(1,
			 (sizeof(struct vfs_fsal_obj_handle) +
			  sizeof(vfs_file_handle_t)),
			 MEM_COMP_FSAL);

	hdl->handle = (vfs_file_handle_t *)&hdl[1];

	return hdl;
}

int vfs_sub_init_handle(struct vfs_fsal_export *myself,
			struct vfs_fsal_obj_handle *hdl, const char *path)
{
	(void)path;
	hdl->sub_ops = &swfs_obj_subops;
	return 0;
}

static int swfs_open_beneath(int root_fd, const char *relpath)
{
	const char *name = (relpath != NULL && relpath[0] != '\0')
				   ? relpath
				   : ".";

	/* openat2() with RESOLVE_BENEATH is not usable here: FUSE rejects it
	 * with EBUSY.  The path comes from the resolver and is re-validated
	 * with fstat right after the open, so a plain relative open suffices.
	 */
	return openat(root_fd, name,
		      O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
}

/* Object id of an open object.  The inode number reported by SeaweedFS FUSE
 * is durable and identical on every gateway, so it is the source of truth.
 * An xattr, when one is present, overrides it.
 */
static int swfs_id_of_fd(int fd, struct swfs_object_id *id)
{
	struct stat st;

	if (swfs_object_id_get(fd, swfs_resolver_xattr_name(), id) == 0 &&
	    !swfs_object_id_is_zero(id))
		return 0;

	if (fstat(fd, &st) != 0)
		return -errno;

	return swfs_object_id_from_ino((uint64_t)st.st_ino, id);
}

/* Remember where an open object lives, so the handle we are about to issue can
 * be resolved again without a resolver round trip.
 */
static void swfs_remember_fd(int fd, const struct swfs_object_id *id)
{
	char proc[64];
	char path[PATH_MAX];
	ssize_t len;
	size_t rootlen;

	snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
	len = readlink(proc, path, sizeof(path) - 1);
	if (len <= 0 || (size_t)len >= sizeof(path))
		return;
	path[len] = '\0';

	rootlen = strlen(swfs_export_path);
	if (rootlen == 0 || strncmp(path, swfs_export_path, rootlen) != 0)
		return;

	if (path[rootlen] == '\0')
		swfs_resolver_remember(id, "");
	else if (path[rootlen] == '/')
		swfs_resolver_remember(id, path + rootlen + 1);
}

/* Returns 0 when the object is proven to be the one the handle refers to.
 * A missing object id is a hard failure: without it we cannot tell an inode
 * reuse from a legitimate object, and silently serving the wrong file is
 * worse than an ESTALE.
 */
static int swfs_verify_fd(int fd, const struct swfs_object_id *id)
{
	struct swfs_object_id got;
	int ret;

	if (!swfs_resolver_verify_object_id())
		return 0;

	/* The export root is addressed by the reserved zero id and never
	 * carries an inode based id of its own.
	 */
	if (swfs_object_id_is_zero(id))
		return swfs_is_export_root(fd) ? 0 : -ESTALE;

	ret = swfs_id_of_fd(fd, &got);
	if (ret == -ENOENT)
		return -ESTALE;
	if (ret != 0)
		return -EAGAIN;

	return swfs_object_id_equal(&got, id) ? 0 : -ESTALE;
}

static bool swfs_is_export_root(int fd)
{
	struct stat st, root_st;

	if (swfs_root_fd < 0 || fd < 0)
		return false;

	if (fstat(fd, &st) != 0 || fstat(swfs_root_fd, &root_st) != 0)
		return false;

	return st.st_dev == root_st.st_dev && st.st_ino == root_st.st_ino;
}

static fsal_status_t swfs_handle_to_wire(const struct fsal_obj_handle *obj_hdl,
					 fsal_digesttype_t output_type,
					 struct gsh_buffdesc *fh_desc)
{
	struct vfs_fsal_obj_handle *vfs_hdl =
		container_of(obj_hdl, struct vfs_fsal_obj_handle, obj_handle);
	struct swfs_object_id id;
	fsal_errors_t fsal_error = ERR_FSAL_NO_ERROR;
	int fd, ret, flags;

	if (output_type != FSAL_DIGEST_NFSV4)
		return fsalstat(ERR_FSAL_NOTSUPP, 0);

	if (fh_desc == NULL || fh_desc->addr == NULL ||
	    fh_desc->len < SWFS_HANDLE_SIZE)
		return fsalstat(ERR_FSAL_TOOSMALL, 0);

	if (obj_hdl->type == SYMBOLIC_LINK)
		return fsalstat(ERR_FSAL_NOTSUPP, 0);

	flags = (obj_hdl->type == DIRECTORY) ? (O_RDONLY | O_DIRECTORY)
					     : O_RDONLY;
	fd = vfs_fsal_open(vfs_hdl, flags, &fsal_error);
	if (fd < 0)
		return fsalstat(fsal_error, -fd);

	if (swfs_is_export_root(fd)) {
		/* The export root is addressed by the reserved zero id. */
		memset(&id, 0, sizeof(id));
		ret = 0;
	} else {
		ret = swfs_id_of_fd(fd, &id);
	}

	/* Populate the path cache while the descriptor is still open, so a
	 * later resolution of this handle does not need a resolver round trip.
	 */
	if (ret == 0)
		swfs_remember_fd(fd, &id);

	close(fd);

	if (ret != 0)
		return fsalstat(ERR_FSAL_STALE, -ret);

	if (swfs_handle_encode(&id, swfs_resolver_cluster_uuid(), fh_desc->addr,
			       fh_desc->len) != SWFS_HANDLE_SIZE)
		return fsalstat(ERR_FSAL_TOOSMALL, 0);

	fh_desc->len = SWFS_HANDLE_SIZE;

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfs_wire_to_host(struct fsal_export *exp_hdl,
				       fsal_digesttype_t in_type,
				       struct gsh_buffdesc *fh_desc, int flags)
{
	struct fsal_filesystem *fs = exp_hdl->root_fs;
	struct swfs_object_id id;
	char relpath[PATH_MAX];
	vfs_file_handle_t *fh = NULL;
	int fd, ret;

	if (in_type != FSAL_DIGEST_NFSV4)
		return fsalstat(ERR_FSAL_NOTSUPP, 0);

	if (fh_desc == NULL || fh_desc->addr == NULL || fs == NULL)
		return fsalstat(ERR_FSAL_INVAL, 0);

	LogDebug(COMPONENT_FSAL, "SWFS: wire_to_host len=%zu", fh_desc->len);

	if (swfs_handle_decode(fh_desc->addr, fh_desc->len,
			       swfs_resolver_cluster_uuid(), &id) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	ret = swfs_resolver_lookup(&id, relpath, sizeof(relpath));
	if (ret == -ENOENT)
		return fsalstat(ERR_FSAL_STALE, ENOENT);
	if (ret == -EINVAL) {
		/* No resolver configured and the id was never seen by this
		 * gateway: the handle cannot be resolved at all, so telling
		 * the client to retry would only hang it forever.
		 */
		return fsalstat(ERR_FSAL_STALE, ESTALE);
	}
	if (ret != 0) {
		LogDebug(COMPONENT_FSAL, "SWFS: lookup failed: %d", ret);
		return fsalstat(ERR_FSAL_DELAY, -ret);
	}

	if (swfs_root_fd < 0)
		return fsalstat(ERR_FSAL_IO, EBADF);

	fd = swfs_open_beneath(swfs_root_fd, relpath);
	if (fd < 0) {
		ret = -errno;

		LogDebug(COMPONENT_FSAL, "SWFS: openat <%s> failed: %s",
			 relpath, strerror(-ret));

		if (ret == -ENOENT || ret == -ENOTDIR)
			return fsalstat(ERR_FSAL_STALE, -ret);
		if (ret == -EACCES || ret == -EPERM)
			return fsalstat(ERR_FSAL_ACCESS, -ret);

		return posix2fsal_status(-ret);
	}

	ret = swfs_verify_fd(fd, &id);
	if (ret != 0) {
		LogDebug(COMPONENT_FSAL, "SWFS: verify <%s> failed: %d",
			 relpath, ret);
		close(fd);

		if (ret == -ESTALE) {
			/* The cached mapping no longer matches the object. */
			swfs_resolver_forget(&id);
			return fsalstat(ERR_FSAL_STALE, ESTALE);
		}

		return fsalstat(ERR_FSAL_DELAY, -ret);
	}

	vfs_alloc_handle(fh);
	if (vfs_fd_to_handle(fd, fs, fh) != 0) {
		LogDebug(COMPONENT_FSAL, "SWFS: fd_to_handle <%s> failed: %s",
			 relpath, strerror(errno));
		close(fd);
		return fsalstat(ERR_FSAL_IO, errno);
	}
	close(fd);

	if (fh_desc->len < fh->handle_len)
		return fsalstat(ERR_FSAL_TOOSMALL, 0);

	memcpy(fh_desc->addr, fh->handle_data, fh->handle_len);
	fh_desc->len = fh->handle_len;

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}
