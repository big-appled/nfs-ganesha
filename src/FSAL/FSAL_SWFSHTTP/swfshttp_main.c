/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfshttp_main.c - SeaweedFS HTTP FSAL module
 *
 * This FSAL serves NFSv4.1/4.2 directly from the SeaweedFS filer HTTP API.
 * It deliberately bypasses weed mount (FUSE); every metadata operation is a
 * filer HTTP request and file data is uploaded with a single PUT per file.
 */

#include "config.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "fsal.h"
#include "FSAL/fsal_init.h"
#include "fsal_convert.h"

#include "swfshttp_int.h"

const char swfshttp_myname[] = SWFSHTTP_NAME;

struct swfshttp_module SWFSHTTP = {
	.fsal = {
		.fs_info = {
			.maxfilesize = INT64_MAX,
			.maxlink = 1,
			.maxnamelen = 255,
			.maxpathlen = 1024,
			.no_trunc = true,
			.chown_restricted = true,
			.case_insensitive = false,
			.case_preserving = true,
			.link_support = false,
			.symlink_support = false,
			.cansettime = false,
			.lock_support = false,
			.lock_support_async_block = false,
			.named_attr = false,
			.unique_handles = true,
			.acl_support = 0,
			.homogenous = true,
			.supported_attrs = ATTRS_POSIX,
			.maxread = FSAL_MAXIOSIZE,
			.maxwrite = FSAL_MAXIOSIZE,
			.umask = 0,
			.auth_exportpath_xdev = false,
			.link_supports_permission_checks = false,
			.readdir_plus = true,
			.expire_time_parent = -1,
			.xattr_support = false,
		},
	},
	.filer_url = NULL,
	.cluster_uuid = NULL,
	.spool_dir = NULL,
	.io_timeout = 30,
};

static int parse_uuid(const char *s, uint8_t out[SWFSHTTP_UUID_SIZE])
{
	int i;

	if (s == NULL || strlen(s) != SWFSHTTP_UUID_SIZE * 2)
		return -EINVAL;

	for (i = 0; i < SWFSHTTP_UUID_SIZE; i++) {
		int hi, lo;
		char a = s[i * 2], b = s[i * 2 + 1];

		if (a >= '0' && a <= '9')
			hi = a - '0';
		else if (a >= 'a' && a <= 'f')
			hi = a - 'a' + 10;
		else if (a >= 'A' && a <= 'F')
			hi = a - 'A' + 10;
		else
			return -EINVAL;

		if (b >= '0' && b <= '9')
			lo = b - '0';
		else if (b >= 'a' && b <= 'f')
			lo = b - 'a' + 10;
		else if (b >= 'A' && b <= 'F')
			lo = b - 'A' + 10;
		else
			return -EINVAL;

		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

static struct config_item swfshttp_params[] = {
	CONF_ITEM_STR("filer_url", 1, 511, "http://127.0.0.1:8888",
		      swfshttp_module, filer_url),
	CONF_ITEM_STR("cluster_uuid", 0, 63, "00112233445566778899aabbccddeeff",
		      swfshttp_module, cluster_uuid),
	CONF_ITEM_STR("spool_dir", 0, 511, "/tmp", swfshttp_module, spool_dir),
	CONF_ITEM_UI32("io_timeout", 1, 3600, 30, swfshttp_module, io_timeout),
	CONF_ITEM_UI64("maxread", 512, FSAL_MAXIOSIZE, FSAL_MAXIOSIZE,
		       swfshttp_module, fsal.fs_info.maxread),
	CONF_ITEM_UI64("maxwrite", 512, FSAL_MAXIOSIZE, FSAL_MAXIOSIZE,
		       swfshttp_module, fsal.fs_info.maxwrite),
	CONFIG_EOL
};

struct config_block swfshttp_param = {
	.dbus_interface_name = "org.ganesha.nfsd.config.fsal.swfshttp",
	.blk_desc.name = "SWFSHTTP",
	.blk_desc.type = CONFIG_BLOCK,
	.blk_desc.u.blk.init = noop_conf_init,
	.blk_desc.u.blk.params = swfshttp_params,
	.blk_desc.u.blk.commit = noop_conf_commit,
	.mem_comp = MEM_COMP_CONFIG
};

static fsal_status_t swfshttp_init_config(struct fsal_module *fsal_module,
					  config_file_t config_struct,
					  struct config_error_type *err_type)
{
	int prev_errors = err_type->errors;
	int i;

	(void)fsal_module;

	(void)load_config_from_parse(config_struct, &swfshttp_param, &SWFSHTTP,
				     true, err_type);

	if ((err_type->errors > prev_errors) &&
	    !config_error_is_harmless(err_type))
		return fsalstat(ERR_FSAL_INVAL, 0);

	/* The config parser only applies defaults when the block is present.
	 * Fill in sane values if the block was omitted entirely. */
	if (SWFSHTTP.filer_url == NULL)
		SWFSHTTP.filer_url =
			gsh_strdup("http://127.0.0.1:8888", MEM_COMP_FSAL);
	if (SWFSHTTP.cluster_uuid == NULL)
		SWFSHTTP.cluster_uuid =
			gsh_strdup("00112233445566778899aabbccddeeff",
				   MEM_COMP_FSAL);
	if (SWFSHTTP.spool_dir == NULL)
		SWFSHTTP.spool_dir = gsh_strdup("/tmp", MEM_COMP_FSAL);

	if (SWFSHTTP.filer_url == NULL || SWFSHTTP.cluster_uuid == NULL ||
	    SWFSHTTP.spool_dir == NULL)
		return fsalstat(ERR_FSAL_NOMEM, 0);

	if (parse_uuid(SWFSHTTP.cluster_uuid, SWFSHTTP.cluster_bytes) != 0) {
		LogCrit(COMPONENT_FSAL,
			"SWFSHTTP: cluster_uuid '%s' (len %zu) must be 32 hex characters",
			SWFSHTTP.cluster_uuid, strlen(SWFSHTTP.cluster_uuid));
		return fsalstat(ERR_FSAL_INVAL, 0);
	}

	SWFSHTTP.fsid_major = 0;
	for (i = 0; i < 8; i++)
		SWFSHTTP.fsid_major = (SWFSHTTP.fsid_major << 8) |
				      SWFSHTTP.cluster_bytes[i];
	if (SWFSHTTP.fsid_major == 0)
		SWFSHTTP.fsid_major = 0x53574653; /* "SWFS" */

	display_fsinfo(&SWFSHTTP.fsal);

	LogEvent(COMPONENT_FSAL,
		 "SWFSHTTP: filer %s, spool %s, timeout %u",
		 SWFSHTTP.filer_url, SWFSHTTP.spool_dir,
		 SWFSHTTP.io_timeout);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

MODULE_INIT void swfshttp_init(void)
{
	int retval;
	struct fsal_module *myself = &SWFSHTTP.fsal;

	retval = register_fsal(myself, swfshttp_myname, FSAL_MAJOR_VERSION,
			       FSAL_MINOR_VERSION, FSAL_ID_EXPERIMENTAL);
	if (retval != 0) {
		fprintf(stderr, "SWFSHTTP module failed to register\n");
		return;
	}

	myself->m_ops.create_export = swfshttp_create_export;
	myself->m_ops.update_export = swfshttp_update_export;
	myself->m_ops.init_config = swfshttp_init_config;

	swfshttp_handle_ops_init(&SWFSHTTP.handle_ops);

	if (swfshttp_http_global_init() != 0)
		fprintf(stderr, "SWFSHTTP: curl_global_init failed\n");
}

MODULE_FINI void swfshttp_unload(void)
{
	int retval;

	swfshttp_http_global_fini();

	retval = unregister_fsal(&SWFSHTTP.fsal);
	if (retval != 0) {
		fprintf(stderr, "SWFSHTTP module failed to unregister\n");
		return;
	}
}
