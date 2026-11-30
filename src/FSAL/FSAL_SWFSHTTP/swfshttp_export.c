/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfshttp_export.c - export operations for the SeaweedFS HTTP FSAL
 */

#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fsal.h"
#include "fsal_convert.h"
#include "FSAL/fsal_commonlib.h"
#include "FSAL/fsal_config.h"
#include "nfs_exports.h"
#include "nfs_core.h"
#include "export_mgr.h"

#include "swfshttp_int.h"

static void normalize_path(const char *in, char *out, size_t outlen)
{
	size_t len;

	if (in == NULL || in[0] == '\0') {
		snprintf(out, outlen, "/");
		return;
	}

	snprintf(out, outlen, "%s", in);
	len = strlen(out);
	while (len > 1 && out[len - 1] == '/')
		out[--len] = '\0';
}

static void swfshttp_free_state(struct state_t *state)
{
	struct swfshttp_state *s = swfshttp_state_of(state);

	gsh_free(s, MEM_COMP_FSAL);
}

static struct state_t *swfshttp_alloc_state(
	struct fsal_export *exp_hdl, enum state_type state_type,
	struct state_t *related_state)
{
	struct swfshttp_state *s;

	(void)exp_hdl;

	s = gsh_calloc(1, sizeof(*s), MEM_COMP_FSAL);
	init_state(&s->state, swfshttp_free_state, state_type, related_state);
	s->openflags = FSAL_O_CLOSED;
	return &s->state;
}

static void swfshttp_release_export(struct fsal_export *exp_hdl)
{
	struct swfshttp_export *myself = swfshttp_export_of(exp_hdl);

	swfshttp_map_destroy(&myself->map);
	fsal_detach_export(exp_hdl->fsal, &exp_hdl->exports);
	free_export_ops(exp_hdl);
	gsh_free(myself, MEM_COMP_FSAL);
}

static fsal_status_t swfshttp_lookup_path(struct fsal_export *exp_hdl,
					  const char *path,
					  struct fsal_obj_handle **handle,
					  struct fsal_attrlist *attrs_out)
{
	struct swfshttp_export *myself = swfshttp_export_of(exp_hdl);
	char norm[PATH_MAX];
	struct swfshttp_meta m;
	fsal_status_t st;

	normalize_path(path, norm, sizeof(norm));

	if (strcmp(norm, myself->root_path) != 0) {
		LogCrit(COMPONENT_FSAL,
			"SWFSHTTP: lookup_path %s does not match export root %s",
			norm, myself->root_path);
		return fsalstat(ERR_FSAL_NOENT, ENOENT);
	}

	st = swfshttp_stat_path(myself, myself->root_path, &m);
	if (FSAL_IS_ERROR(st))
		return st;

	myself->root_ino = m.inode;

	return swfshttp_make_obj(myself, myself->root_path, &m, handle,
				 attrs_out);
}

static fsal_status_t swfshttp_wire_to_host(struct fsal_export *exp_hdl,
					   fsal_digesttype_t in_type,
					   struct gsh_buffdesc *fh_desc,
					   int flags)
{
	const uint8_t *p = fh_desc->addr;

	(void)exp_hdl;
	(void)flags;

	if (in_type != FSAL_DIGEST_NFSV4)
		return fsalstat(ERR_FSAL_NOTSUPP, ENOTSUP);

	if (fh_desc->len < SWFSHTTP_HANDLE_V1_SIZE ||
	    fh_desc->len > SWFSHTTP_HANDLE_MAX)
		return fsalstat(ERR_FSAL_BADHANDLE, 0);

	if ((p[0] != 1 && p[0] != 2) ||
	    memcmp(p + 2, SWFSHTTP.cluster_bytes, SWFSHTTP_UUID_SIZE) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	if (p[0] == 1 && fh_desc->len != SWFSHTTP_HANDLE_V1_SIZE)
		return fsalstat(ERR_FSAL_BADHANDLE, 0);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfshttp_create_handle(struct fsal_export *exp_hdl,
					    struct gsh_buffdesc *hdl_desc,
					    struct fsal_obj_handle **handle,
					    struct fsal_attrlist *attrs_out)
{
	struct swfshttp_export *myself = swfshttp_export_of(exp_hdl);
	struct swfshttp_meta m;
	char hpath[SWFSHTTP_HANDLE_V2_PATH_MAX + 1];
	char path[PATH_MAX];
	uint64_t ino = 0;
	fsal_status_t st;
	int rc;

	hpath[0] = '\0';
	rc = swfshttp_handle_decode(SWFSHTTP.cluster_bytes, hdl_desc->addr,
				    hdl_desc->len, &ino, hpath, sizeof(hpath));
	if (rc != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	if (ino != 0 && ino == myself->root_ino) {
		snprintf(path, sizeof(path), "%s", myself->root_path);
	} else if (swfshttp_map_get(&myself->map, ino, path, sizeof(path)) ==
		   0) {
		/* Fast path: this gateway already knows the id. */
	} else if (hpath[0] != '\0') {
		/* The handle carries its path (v2); any gateway of the same
		 * cluster can resolve it without prior state.  The id is
		 * re-validated against the filer inode below, so a renamed
		 * or recreated object cannot alias to a wrong handle. */
		snprintf(path, sizeof(path), "%s", hpath);
	} else {
		LogDebug(COMPONENT_FSAL,
			 "SWFSHTTP: no path for ino %llu, returning ESTALE",
			 (unsigned long long)ino);
		return fsalstat(ERR_FSAL_STALE, ESTALE);
	}

	st = swfshttp_stat_path(myself, path, &m);
	if (FSAL_IS_ERROR(st))
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	if ((ino & SWFSHTTP_SYNTHETIC_ID) == 0 && m.inode != ino) {
		/* The name now refers to a different object; drop the stale
		 * mapping instead of handing out a wrong handle. */
		swfshttp_map_remove(&myself->map, ino);
		return fsalstat(ERR_FSAL_STALE, ESTALE);
	}

	/* Pin the id -> path mapping so later handle_to_wire calls on this
	 * gateway keep resolving locally. */
	(void)swfshttp_map_put(&myself->map, ino, path);

	return swfshttp_make_obj(myself, path, &m, handle, attrs_out);
}

static struct config_item swfshttp_export_params[] = {
	CONF_ITEM_NOOP("name"),
	CONFIG_EOL
};

static struct config_block swfshttp_export_param_block = {
	.dbus_interface_name = "org.ganesha.nfsd.config.fsal.swfshttp-export%d",
	.blk_desc.name = "FSAL",
	.blk_desc.type = CONFIG_BLOCK,
	.blk_desc.u.blk.init = noop_conf_init,
	.blk_desc.u.blk.params = swfshttp_export_params,
	.blk_desc.u.blk.commit = noop_conf_commit,
	.mem_comp = MEM_COMP_FSAL
};

static void swfshttp_export_ops_init(struct export_ops *ops)
{
	ops->release = swfshttp_release_export;
	ops->lookup_path = swfshttp_lookup_path;
	ops->wire_to_host = swfshttp_wire_to_host;
	ops->create_handle = swfshttp_create_handle;
	ops->alloc_state = swfshttp_alloc_state;
}

fsal_status_t swfshttp_create_export(struct fsal_module *fsal_hdl,
				     void *parse_node,
				     struct config_error_type *err_type,
				     const struct fsal_up_vector *up_ops)
{
	struct swfshttp_export *myself;
	struct swfshttp_meta m;
	int retval = 0;
	fsal_status_t status = { 0, 0 };

	myself = gsh_calloc(1, sizeof(*myself), MEM_COMP_FSAL);
	myself->module = &SWFSHTTP;

	fsal_export_init(&myself->export);
	swfshttp_export_ops_init(&myself->export.exp_ops);

	retval = load_config_from_node(parse_node, &swfshttp_export_param_block,
				       myself, true, err_type);
	if (retval != 0) {
		status = posix2fsal_status(EINVAL);
		goto err_free;
	}

	retval = fsal_attach_export(fsal_hdl, &myself->export.exports);
	if (retval != 0) {
		LogMajor(COMPONENT_FSAL, "SWFSHTTP: could not attach export");
		status = posix2fsal_status(retval);
		goto err_free;
	}

	myself->export.fsal = fsal_hdl;
	myself->export.up_ops = up_ops;

	normalize_path(CTX_FULLPATH(op_ctx), myself->root_path,
		       sizeof(myself->root_path));

	if (swfshttp_map_init(&myself->map) != 0) {
		status = posix2fsal_status(ENOMEM);
		goto err_free;
	}

	op_ctx->fsal_export = &myself->export;

	/* Best effort: learn the root inode up front so that handles for the
	 * export root can be resolved right away. */
	if (FSAL_IS_ERROR(swfshttp_stat_path(myself, myself->root_path, &m))) {
		LogEvent(COMPONENT_FSAL,
			 "SWFSHTTP: export root %s is not reachable yet",
			 myself->root_path);
	} else {
		myself->root_ino = m.inode;
	}

	LogEvent(COMPONENT_FSAL,
		 "SWFSHTTP: export root %s via filer %s",
		 myself->root_path, SWFSHTTP.filer_url);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);

err_free:
	free_export_ops(&myself->export);
	gsh_free(myself, MEM_COMP_FSAL);
	return status;
}

fsal_status_t swfshttp_update_export(struct fsal_module *fsal_hdl,
				     void *parse_node,
				     struct config_error_type *err_type,
				     struct fsal_export *original,
				     struct fsal_module *updated_super)
{
	return update_export(fsal_hdl, parse_node, err_type, original,
			     updated_super);
}
