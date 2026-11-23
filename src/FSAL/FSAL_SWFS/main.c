// SPDX-License-Identifier: LGPL-3.0-or-later
/*
 * main.c - SeaweedFS NFS gateway FSAL module
 *
 * The module keeps the VFS object model and I/O path, so all data access is
 * still performed by the regular weed mount of the SeaweedFS namespace.
 * Only the wire handle semantics are replaced, see subfsal_swfs.c.
 */

#include "config.h"

#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#include "gsh_list.h"
#include "fsal.h"
#include "FSAL/fsal_init.h"
#include "fsal_handle_syscalls.h"
#include "vfs_methods.h"
#include "swfs_resolver.h"

#ifndef ENABLE_VFS_ACL
#define SWFS_SUPPORTED_ATTRIBUTES                                   \
	((const attrmask_t)(ATTRS_POSIX | ATTR4_XATTR | ATTR4_FS_LOCATIONS | \
			    ATTR4_NAMED_ATTR | ATTR4_MOUNTED_ON_FILEID))
#else
#define SWFS_SUPPORTED_ATTRIBUTES                                   \
	((const attrmask_t)(ATTRS_POSIX | ATTR_ACL | ATTR4_XATTR | \
			    ATTR4_FS_LOCATIONS | ATTR4_NAMED_ATTR | \
			    ATTR4_MOUNTED_ON_FILEID))
#endif

const char myname[] = "SWFS";

/* Module private storage.  The leading fields must stay layout compatible
 * with struct vfs_fsal_module: the shared VFS code casts to it.
 */
struct swfs_module {
	struct fsal_module module;
	struct fsal_obj_ops handle_ops;
	bool only_one_user;
	char object_id_xattr[256];
	char cluster_uuid[64];
	char resolver_url[512];
	bool verify_object_id;
};

static struct swfs_module SWFS = {
	.module = {
		.fs_info = {
			.maxfilesize = INT64_MAX,
			.maxlink = _POSIX_LINK_MAX,
			.maxnamelen = 1024,
			.maxpathlen = 1024,
			.no_trunc = true,
			.chown_restricted = true,
			.case_insensitive = false,
			.case_preserving = true,
			/* Byte range locks are not coordinated across gateways,
			 * so never advertise them.
			 */
			.lock_support = false,
			.lock_support_async_block = false,
			.named_attr = false,
			.unique_handles = true,
			.acl_support = FSAL_ACLSUPPORT_ALLOW,
			.homogenous = true,
			.supported_attrs = SWFS_SUPPORTED_ATTRIBUTES,
			.maxread = FSAL_MAXIOSIZE,
			.maxwrite = FSAL_MAXIOSIZE,
			.link_supports_permission_checks = false,
			.expire_time_parent = -1,
			.xattr_support = true,
		}
	},
	.only_one_user = false,
	.object_id_xattr = "user.seaweedfs.nfs_object_id",
	.verify_object_id = true,
};

static struct config_item swfs_params[] = {
	CONF_ITEM_BOOL("link_support", true, swfs_module,
		       module.fs_info.link_support),
	CONF_ITEM_BOOL("symlink_support", true, swfs_module,
		       module.fs_info.symlink_support),
	CONF_ITEM_BOOL("cansettime", true, swfs_module,
		       module.fs_info.cansettime),
	CONF_ITEM_UI64("maxread", 512, FSAL_MAXIOSIZE, FSAL_MAXIOSIZE,
		       swfs_module, module.fs_info.maxread),
	CONF_ITEM_UI64("maxwrite", 512, FSAL_MAXIOSIZE, FSAL_MAXIOSIZE,
		       swfs_module, module.fs_info.maxwrite),
	CONF_ITEM_MODE("umask", 0, swfs_module, module.fs_info.umask),
	CONF_ITEM_BOOL("auth_xdev_export", false, swfs_module,
		       module.fs_info.auth_exportpath_xdev),
	CONF_ITEM_BOOL("only_one_user", false, swfs_module, only_one_user),
	CONF_ITEM_BOOL("named_attr", false, swfs_module,
		       module.fs_info.named_attr),
	CONF_ITEM_STR("object_id_xattr", 1, 255,
		      "user.seaweedfs.nfs_object_id", swfs_module,
		      object_id_xattr),
	CONF_ITEM_STR("cluster_uuid", 0, 63, "", swfs_module, cluster_uuid),
	CONF_ITEM_STR("resolver_url", 0, 511, "", swfs_module, resolver_url),
	CONF_ITEM_BOOL("verify_object_id", true, swfs_module,
		       verify_object_id),
	CONFIG_EOL
};

struct config_block swfs_param = {
	.dbus_interface_name = "org.ganesha.nfsd.config.fsal.swfs",
	.blk_desc.name = "SWFS",
	.blk_desc.type = CONFIG_BLOCK,
	.blk_desc.u.blk.init = noop_conf_init,
	.blk_desc.u.blk.params = swfs_params,
	.blk_desc.u.blk.commit = noop_conf_commit,
	.mem_comp = MEM_COMP_CONFIG
};

static fsal_status_t init_config(struct fsal_module *fsal_module,
				 config_file_t config_struct,
				 struct config_error_type *err_type)
{
	int prev_errors = err_type->errors;

	(void)load_config_from_parse(config_struct, &swfs_param, &SWFS, true,
				     err_type);

	if ((err_type->errors > prev_errors) &&
	    !config_error_is_harmless(err_type))
		return fsalstat(ERR_FSAL_INVAL, 0);

	if (SWFS.cluster_uuid[0] == '\0')
		LogCrit(COMPONENT_FSAL,
			"SWFS: cluster_uuid is not configured, file handles "
			"are not safe across clusters");

	if (SWFS.resolver_url[0] == '\0')
		LogEvent(COMPONENT_FSAL,
			 "SWFS: no resolver_url configured, only handles "
			 "created by this gateway can be resolved");

	swfs_resolver_set_xattr(SWFS.object_id_xattr);
	swfs_resolver_configure(SWFS.cluster_uuid, SWFS.resolver_url,
				SWFS.verify_object_id);

	display_fsinfo(&SWFS.module);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

MODULE_INIT void swfs_init(void)
{
	int retval;
	struct fsal_module *myself = &SWFS.module;

	retval = register_fsal(myself, myname, FSAL_MAJOR_VERSION,
			       FSAL_MINOR_VERSION, FSAL_ID_EXPERIMENTAL);
	if (retval != 0) {
		fprintf(stderr, "SWFS module failed to register");
		return;
	}

	myself->m_ops.create_export = vfs_create_export;
	myself->m_ops.update_export = vfs_update_export;
	myself->m_ops.init_config = init_config;

	vfs_handle_ops_init(&SWFS.handle_ops);
}

MODULE_FINI void swfs_unload(void)
{
	int retval;

	retval = unregister_fsal(&SWFS.module);
	if (retval != 0) {
		fprintf(stderr, "SWFS module failed to unregister");
		return;
	}
}
