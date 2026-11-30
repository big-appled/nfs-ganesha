/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfshttp_handle.c - object operations for the SeaweedFS HTTP FSAL
 *
 * Files are addressed by path on the filer.  Writes are accumulated in a
 * local spool file and uploaded with a single atomic PUT on commit/close, so
 * a partially written file is never visible to other gateways.
 */

#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include "fsal.h"
#include "fsal_convert.h"
#include "FSAL/fsal_commonlib.h"
#include "nfs_exports.h"
#include "nfs_core.h"
#include "export_mgr.h"
#include "sal_functions.h"

#include "swfshttp_int.h"

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

struct swfshttp_export *swfshttp_export_of(struct fsal_export *exp)
{
	return container_of(exp, struct swfshttp_export, export);
}

uint64_t swfshttp_fsid_major(void)
{
	return SWFSHTTP.fsid_major;
}

void swfshttp_join(const char *dir, const char *name, char *out, size_t outlen)
{
	if (strcmp(dir, "/") == 0)
		snprintf(out, outlen, "/%s", name);
	else
		snprintf(out, outlen, "%s/%s", dir, name);
}

const char *swfshttp_basename(const char *path)
{
	const char *s = strrchr(path, '/');

	return s != NULL ? s + 1 : path;
}

object_file_type_t swfshttp_mode_to_type(uint32_t mode)
{
	if (mode & SWFSHTTP_MODE_DIR)
		return DIRECTORY;
	if (mode & SWFSHTTP_MODE_SYMLINK)
		return SYMBOLIC_LINK;
	if (mode & SWFSHTTP_MODE_SOCKET)
		return SOCKET_FILE;
	if (mode & SWFSHTTP_MODE_NAMEDPIPE)
		return FIFO_FILE;
	if (mode & SWFSHTTP_MODE_DEVICE)
		return (mode & SWFSHTTP_MODE_CHARDEV) ? CHARACTER_FILE
						      : BLOCK_FILE;
	return REGULAR_FILE;
}

uint32_t swfshttp_mode_to_posix(uint32_t mode)
{
	uint32_t perm = mode & 0777;

	if (mode & SWFSHTTP_MODE_SETUID)
		perm |= 04000;
	if (mode & SWFSHTTP_MODE_SETGID)
		perm |= 02000;
	if (mode & SWFSHTTP_MODE_STICKY)
		perm |= 01000;
	return perm;
}

int swfshttp_obj_path(struct swfshttp_obj *o, char *out, size_t outlen)
{
	if (o->ino == o->exp->root_ino) {
		snprintf(out, outlen, "%s", o->exp->root_path);
		return 0;
	}
	return swfshttp_map_get(&o->exp->map, o->ino, out, outlen);
}

static fsal_status_t err_from_neg(int rc)
{
	return posix2fsal_status(-rc);
}

static uint64_t ts_to_change(const struct timespec *ts)
{
	return (uint64_t)ts->tv_sec * 1000000000ULL + (uint64_t)ts->tv_nsec;
}

/* Attributes for a file that only exists in the local spool so far. */
static void fill_synth_attrs(struct swfshttp_obj *o,
			     struct fsal_attrlist *attrs)
{
	struct timespec now;

	clock_gettime(CLOCK_REALTIME, &now);

	pthread_mutex_lock(&o->spool.lock);
	attrs->valid_mask = ATTRS_POSIX;
	attrs->supported = ATTRS_POSIX;
	attrs->type = REGULAR_FILE;
	attrs->mode = o->spool.mode;
	attrs->filesize = o->spool.size;
	attrs->spaceused = o->spool.size;
	attrs->owner = o->spool.uid;
	attrs->group = o->spool.gid;
	pthread_mutex_unlock(&o->spool.lock);

	attrs->numlinks = 1;
	attrs->atime = now;
	attrs->mtime = now;
	attrs->ctime = now;
	attrs->creation = now;
	attrs->change = ts_to_change(&now);
	attrs->fileid = o->ino;
	attrs->fsid.major = SWFSHTTP.fsid_major;
	attrs->fsid.minor = 0;
	attrs->generation = 0;
	attrs->expire_time_attr = -1;
}

/* ------------------------------------------------------------------ */
/* Object allocation / attributes                                      */
/* ------------------------------------------------------------------ */

struct swfshttp_obj *swfshttp_obj_alloc(struct swfshttp_export *exp,
					uint64_t ino, object_file_type_t type,
					const char *path)
{
	struct swfshttp_obj *o;
	char resolved[PATH_MAX];
	int wlen;

	o = gsh_calloc(1, sizeof(*o), MEM_COMP_FSAL);
	o->exp = exp;
	o->ino = ino;
	pthread_mutex_init(&o->spool.lock, NULL);
	o->spool.fd = -1;
	o->spool.openflags = FSAL_O_CLOSED;
	o->spool.mode = 0644;

	fsal_obj_handle_init(&o->obj, &exp->export, type, true);
	o->obj.obj_ops = &SWFSHTTP.handle_ops;
	o->obj.fileid = ino;
	o->obj.fsid.major = SWFSHTTP.fsid_major;
	o->obj.fsid.minor = 0;

	if (path == NULL && exp != NULL &&
	    swfshttp_map_get(&exp->map, ino, resolved, sizeof(resolved)) == 0)
		path = resolved;

	wlen = swfshttp_handle_encode(SWFSHTTP.cluster_bytes, ino, path,
				      o->wire, sizeof(o->wire));
	o->wire_len = wlen > 0 ? (size_t)wlen : 0;

	return o;
}

void swfshttp_fill_attrs(struct swfshttp_export *exp,
			 const struct swfshttp_meta *m, uint64_t id,
			 struct fsal_attrlist *attrs)
{
	(void)exp;

	attrs->valid_mask = ATTRS_POSIX;
	attrs->supported = ATTRS_POSIX;
	attrs->type = swfshttp_mode_to_type(m->mode);
	attrs->mode = swfshttp_mode_to_posix(m->mode);
	attrs->filesize = m->size;
	attrs->spaceused = m->size;
	attrs->numlinks = (attrs->type == DIRECTORY) ? 2 : 1;
	attrs->owner = m->uid;
	attrs->group = m->gid;
	attrs->atime = m->atime;
	attrs->mtime = m->mtime;
	attrs->ctime = m->mtime;
	attrs->creation = m->crtime;
	attrs->change = ts_to_change(&m->mtime);
	attrs->fileid = id;
	attrs->fsid.major = SWFSHTTP.fsid_major;
	attrs->fsid.minor = 0;
	attrs->generation = 0;
	attrs->expire_time_attr = -1;
}

/* Return the stable session id for a path, assigning one on first sight. */
uint64_t swfshttp_resolve_id(struct swfshttp_export *exp, const char *path,
			     uint64_t filer_ino)
{
	uint64_t id;

	if (swfshttp_map_id_for_path(&exp->map, path, &id) == 0)
		return id;

	if (filer_ino == 0)
		id = swfshttp_map_new_id();
	else
		id = filer_ino;

	(void)swfshttp_map_put(&exp->map, id, path);
	return id;
}

fsal_status_t swfshttp_stat_path(struct swfshttp_export *exp, const char *path,
				 struct swfshttp_meta *m)
{
	char *json = NULL;
	size_t len = 0;
	int rc;

	(void)exp;

	rc = swfshttp_http_get_meta(path, &json, &len);
	if (rc != 0)
		return err_from_neg(rc);

	rc = swfshttp_meta_parse(json, len, m);
	free(json);
	if (rc != 0)
		return fsalstat(ERR_FSAL_SERVERFAULT, 0);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

fsal_status_t swfshttp_make_obj(struct swfshttp_export *exp, const char *path,
				const struct swfshttp_meta *m,
				struct fsal_obj_handle **handle,
				struct fsal_attrlist *attrs_out)
{
	struct swfshttp_obj *o;
	object_file_type_t type = swfshttp_mode_to_type(m->mode);
	uint64_t id = swfshttp_resolve_id(exp, path, m->inode);

	o = swfshttp_obj_alloc(exp, id, type, path);

	*handle = &o->obj;
	if (attrs_out != NULL)
		swfshttp_fill_attrs(exp, m, id, attrs_out);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

/* ------------------------------------------------------------------ */
/* Handle encoding                                                     */
/* ------------------------------------------------------------------ */

int swfshttp_handle_encode(const uint8_t uuid[SWFSHTTP_UUID_SIZE], uint64_t ino,
			   const char *path, uint8_t *out, size_t outlen)
{
	size_t plen = 0;
	int i;

	if (path != NULL)
		plen = strlen(path);

	if (plen > 0 && plen <= SWFSHTTP_HANDLE_V2_PATH_MAX &&
	    outlen >= SWFSHTTP_HANDLE_V2_HDR + plen) {
		memset(out, 0, SWFSHTTP_HANDLE_V2_HDR);
		out[0] = 2; /* version */
		out[1] = 0; /* flags */
		memcpy(out + 2, uuid, SWFSHTTP_UUID_SIZE);
		for (i = 0; i < 8; i++)
			out[18 + i] = (uint8_t)(ino >> (56 - 8 * i));
		out[26] = (uint8_t)(plen >> 8);
		out[27] = (uint8_t)(plen & 0xff);
		memcpy(out + SWFSHTTP_HANDLE_V2_HDR, path, plen);
		return SWFSHTTP_HANDLE_V2_HDR + plen;
	}

	if (outlen < SWFSHTTP_HANDLE_V1_SIZE)
		return -EINVAL;

	memset(out, 0, SWFSHTTP_HANDLE_V1_SIZE);
	out[0] = 1; /* version */
	out[1] = 0; /* flags */
	memcpy(out + 2, uuid, SWFSHTTP_UUID_SIZE);
	for (i = 0; i < 8; i++)
		out[18 + i] = (uint8_t)(ino >> (56 - 8 * i));
	return SWFSHTTP_HANDLE_V1_SIZE;
}

int swfshttp_handle_decode(const uint8_t uuid[SWFSHTTP_UUID_SIZE],
			   const void *buf, size_t len, uint64_t *ino,
			   char *path_out, size_t path_outlen)
{
	const uint8_t *p = buf;
	uint64_t v = 0;
	size_t plen;
	int i;

	if (path_out != NULL && path_outlen > 0)
		path_out[0] = '\0';

	if (len != SWFSHTTP_HANDLE_V1_SIZE &&
	    (len < SWFSHTTP_HANDLE_V2_HDR || len > SWFSHTTP_HANDLE_MAX))
		return -ESTALE;
	if (p[0] != 1 && p[0] != 2)
		return -ESTALE;
	if (memcmp(p + 2, uuid, SWFSHTTP_UUID_SIZE) != 0)
		return -ESTALE;

	for (i = 0; i < 8; i++)
		v = (v << 8) | p[18 + i];
	*ino = v;

	if (p[0] == 2 && path_out != NULL && path_outlen > 0) {
		plen = ((size_t)p[26] << 8) | p[27];
		if (len != SWFSHTTP_HANDLE_V2_HDR + plen ||
		    plen >= path_outlen)
			return -ESTALE;
		memcpy(path_out, p + SWFSHTTP_HANDLE_V2_HDR, plen);
		path_out[plen] = '\0';
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Spool helpers                                                       */
/* ------------------------------------------------------------------ */

static fsal_status_t spool_open_file(struct swfshttp_obj *o)
{
	char tmpl[PATH_MAX];
	int fd;

	if (o->spool.fd >= 0)
		return fsalstat(ERR_FSAL_NO_ERROR, 0);

	snprintf(tmpl, sizeof(tmpl), "%s/swfshttp-XXXXXX", SWFSHTTP.spool_dir);
	fd = mkstemp(tmpl);
	if (fd < 0) {
		LogCrit(COMPONENT_FSAL, "SWFSHTTP: mkstemp in %s failed: %s",
			SWFSHTTP.spool_dir, strerror(errno));
		return posix2fsal_status(errno);
	}
	unlink(tmpl);
	o->spool.fd = fd;
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t spool_ensure_base(struct swfshttp_obj *o)
{
	char path[PATH_MAX];
	struct swfshttp_meta m;
	fsal_status_t st;
	int rc;

	if (o->spool.loaded)
		return fsalstat(ERR_FSAL_NO_ERROR, 0);

	if (swfshttp_obj_path(o, path, sizeof(path)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	st = swfshttp_stat_path(o->exp, path, &m);
	if (FSAL_IS_ERROR(st))
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	st = spool_open_file(o);
	if (FSAL_IS_ERROR(st))
		return st;

	if (ftruncate(o->spool.fd, 0) < 0)
		return posix2fsal_status(errno);

	if (m.size > 0) {
		uint64_t got = 0;

		rc = swfshttp_http_get_to_fd(path, o->spool.fd, &got);
		if (rc != 0)
			return err_from_neg(rc);
		o->spool.size = got;
	} else {
		o->spool.size = 0;
	}

	o->spool.mode = swfshttp_mode_to_posix(m.mode) & 0777;
	o->spool.loaded = true;
	o->spool.dirty = false;
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t spool_discard(struct swfshttp_obj *o)
{
	fsal_status_t st = spool_open_file(o);

	if (FSAL_IS_ERROR(st))
		return st;
	if (ftruncate(o->spool.fd, 0) < 0)
		return posix2fsal_status(errno);
	o->spool.size = 0;
	o->spool.loaded = true;
	o->spool.dirty = true;
	if (o->spool.mode == 0)
		o->spool.mode = 0644;
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

fsal_status_t swfshttp_flush(struct swfshttp_obj *o)
{
	char path[PATH_MAX];
	fsal_status_t st;
	int rc;

	pthread_mutex_lock(&o->spool.lock);

	/* The object was unlinked while still open; there is nothing left to
	 * publish and uploading now would resurrect it. */
	if (o->spool.deleted) {
		o->spool.dirty = false;
		pthread_mutex_unlock(&o->spool.lock);
		return fsalstat(ERR_FSAL_NO_ERROR, 0);
	}

	if (!o->spool.dirty) {
		pthread_mutex_unlock(&o->spool.lock);
		return fsalstat(ERR_FSAL_NO_ERROR, 0);
	}

	if (o->spool.fd < 0) {
		pthread_mutex_unlock(&o->spool.lock);
		return fsalstat(ERR_FSAL_IO, EIO);
	}

	if (swfshttp_obj_path(o, path, sizeof(path)) != 0) {
		pthread_mutex_unlock(&o->spool.lock);
		return fsalstat(ERR_FSAL_STALE, ESTALE);
	}

	rc = swfshttp_http_put_fd(path, o->spool.fd, o->spool.size,
				  o->spool.mode, true);
	if (rc != 0) {
		LogCrit(COMPONENT_FSAL,
			"SWFSHTTP: upload of %s (%llu bytes) failed: %s", path,
			(unsigned long long)o->spool.size, strerror(-rc));
		st = err_from_neg(rc);
	} else {
		o->spool.dirty = false;
		o->spool.loaded = true;
		o->spool.pending_create = false;
		st = fsalstat(ERR_FSAL_NO_ERROR, 0);
	}

	pthread_mutex_unlock(&o->spool.lock);
	return st;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

static void swfshttp_release(struct fsal_obj_handle *obj_hdl)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);

	if (o->spool.dirty) {
		fsal_status_t st = swfshttp_flush(o);

		if (FSAL_IS_ERROR(st))
			LogCrit(COMPONENT_FSAL,
				"SWFSHTTP: dirty data lost for ino %llu",
				(unsigned long long)o->ino);
	}

	if (o->spool.fd >= 0)
		close(o->spool.fd);
	pthread_mutex_destroy(&o->spool.lock);

	fsal_obj_handle_fini(obj_hdl, true);
	gsh_free(o, MEM_COMP_FSAL);
}

static fsal_status_t swfshttp_merge(struct fsal_obj_handle *orig_hdl,
				    struct fsal_obj_handle *dupe_hdl)
{
	struct swfshttp_obj *orig = swfshttp_obj_of(orig_hdl);
	struct swfshttp_obj *dupe = swfshttp_obj_of(dupe_hdl);

	if (orig_hdl == dupe_hdl)
		return fsalstat(ERR_FSAL_NO_ERROR, 0);

	return merge_share(orig_hdl, &orig->spool.share, &dupe->spool.share);
}

/* ------------------------------------------------------------------ */
/* Metadata operations                                                 */
/* ------------------------------------------------------------------ */

static fsal_status_t swfshttp_getattrs(struct fsal_obj_handle *obj_hdl,
				       struct fsal_attrlist *outattrs)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	char path[PATH_MAX];
	struct swfshttp_meta m;
	fsal_status_t st;

	/* A lazily created file does not exist on the filer yet.  Report the
	 * local spool state until the first upload. */
	pthread_mutex_lock(&o->spool.lock);
	if (o->spool.pending_create) {
		pthread_mutex_unlock(&o->spool.lock);
		fill_synth_attrs(o, outattrs);
		return fsalstat(ERR_FSAL_NO_ERROR, 0);
	}
	pthread_mutex_unlock(&o->spool.lock);

	if (swfshttp_obj_path(o, path, sizeof(path)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	st = swfshttp_stat_path(o->exp, path, &m);
	if (FSAL_IS_ERROR(st))
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	swfshttp_fill_attrs(o->exp, &m, o->ino, outattrs);

	/* If the object has local dirty data, report the pending size. */
	pthread_mutex_lock(&o->spool.lock);
	if (o->spool.dirty && o->spool.size > outattrs->filesize) {
		outattrs->filesize = o->spool.size;
		outattrs->spaceused = o->spool.size;
	}
	pthread_mutex_unlock(&o->spool.lock);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfshttp_lookup(struct fsal_obj_handle *dir_hdl,
				     const char *name,
				     struct fsal_obj_handle **handle,
				     struct fsal_attrlist *attrs_out)
{
	struct swfshttp_obj *dir = swfshttp_obj_of(dir_hdl);
	char dirpath[PATH_MAX], child[PATH_MAX];
	struct swfshttp_meta m;
	fsal_status_t st;

	if (strcmp(name, ".") == 0) {
		*handle = dir_hdl;
		if (attrs_out != NULL)
			return swfshttp_getattrs(dir_hdl, attrs_out);
		return fsalstat(ERR_FSAL_NO_ERROR, 0);
	}
	if (strcmp(name, "..") == 0)
		return fsalstat(ERR_FSAL_NOENT, ENOENT);

	if (swfshttp_obj_path(dir, dirpath, sizeof(dirpath)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	swfshttp_join(dirpath, name, child, sizeof(child));

	st = swfshttp_stat_path(dir->exp, child, &m);
	if (FSAL_IS_ERROR(st))
		return st;

	if (strcmp(m.fullpath, child) != 0)
		snprintf(child, sizeof(child), "%s", m.fullpath);

	return swfshttp_make_obj(dir->exp, child, &m, handle, attrs_out);
}

struct readdir_ctx {
	fsal_readdir_cb cb;
	void *dir_state;
	attrmask_t attrmask;
	struct swfshttp_export *exp;
	uint64_t pos;
	uint64_t start;
	bool terminated;
	bool failed;
	fsal_status_t st;
};

static bool readdir_entry_cb(const char *key, size_t keylen, const char *val,
			     size_t vallen, bool is_string, void *arg)
{
	struct readdir_ctx *ctx = arg;
	struct swfshttp_meta m;
	struct fsal_obj_handle *handle;
	struct fsal_attrlist attrs;
	enum fsal_dir_result rc;
	uint64_t id;

	(void)key;
	(void)keylen;
	(void)is_string;

	if (swfshttp_meta_parse(val, vallen, &m) != 0)
		return false;

	ctx->pos++;
	if (ctx->pos < ctx->start)
		return false;

	id = swfshttp_resolve_id(ctx->exp, m.fullpath, m.inode);
	ctx->st = swfshttp_make_obj(ctx->exp, m.fullpath, &m, &handle, NULL);
	if (FSAL_IS_ERROR(ctx->st)) {
		ctx->failed = true;
		return true;
	}

	fsal_prepare_attrs(&attrs, ctx->attrmask);
	swfshttp_fill_attrs(ctx->exp, &m, id, &attrs);

	rc = ctx->cb(swfshttp_basename(m.fullpath), handle, &attrs,
		     ctx->dir_state, ctx->pos + 1);
	fsal_release_attrs(&attrs);

	if (rc >= DIR_TERMINATE) {
		ctx->terminated = true;
		return true;
	}
	return false;
}

static fsal_status_t swfshttp_readdir(struct fsal_obj_handle *dir_hdl,
				      fsal_cookie_t *whence, void *dir_state,
				      fsal_readdir_cb cb, attrmask_t attrmask,
				      bool *eof)
{
	struct swfshttp_obj *dir = swfshttp_obj_of(dir_hdl);
	char path[PATH_MAX];
	char lastname[PATH_MAX] = "";
	int page;
	int rc = 0;

	if (swfshttp_obj_path(dir, path, sizeof(path)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	struct readdir_ctx ctx = {
		.cb = cb,
		.dir_state = dir_state,
		.attrmask = attrmask,
		.exp = dir->exp,
		.pos = 0,
		.start = (whence != NULL && *whence > 0) ? *whence : 1,
		.terminated = false,
		.failed = false,
	};

	*eof = true;

	for (page = 0; page < 100000; page++) {
		char *json = NULL;
		size_t len = 0;
		const char *eval = NULL;
		size_t elen = 0;
		const char *more = NULL;
		size_t mlen = 0;
		bool more_str = false;

		rc = swfshttp_http_list(path, lastname[0] ? lastname : NULL,
					10000, &json, &len);
		if (rc != 0)
			return err_from_neg(rc);

		if (swfshttp_json_find(json, json + len, "Entries", &eval,
				       &elen, NULL) && elen > 0 &&
		    eval[0] == '[') {
			swfshttp_json_arr_foreach(eval, eval + elen,
						  readdir_entry_cb, &ctx);
		}

		if (ctx.failed) {
			free(json);
			return ctx.st;
		}

		if (ctx.terminated) {
			free(json);
			*eof = false;
			break;
		}

		if (!swfshttp_json_find(json, json + len, "ShouldDisplayLoadMore",
					&more, &mlen, &more_str) ||
		    !more_str || mlen != 4 || memcmp(more, "true", 4) != 0) {
			free(json);
			break;
		}

		if (!swfshttp_json_find(json, json + len, "LastFileName",
					&more, &mlen, &more_str) ||
		    !more_str || mlen == 0 || mlen >= sizeof(lastname)) {
			free(json);
			break;
		}
		memcpy(lastname, more, mlen);
		lastname[mlen] = '\0';
		free(json);
	}

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfshttp_mkdir(struct fsal_obj_handle *dir_hdl,
				    const char *name,
				    struct fsal_attrlist *attrs_in,
				    struct fsal_obj_handle **new_obj,
				    struct fsal_attrlist *attrs_out,
				    struct fsal_attrlist *parent_pre_attrs_out,
				    struct fsal_attrlist *parent_post_attrs_out)
{
	struct swfshttp_obj *dir = swfshttp_obj_of(dir_hdl);
	char dirpath[PATH_MAX], child[PATH_MAX];
	struct swfshttp_meta m;
	fsal_status_t st;
	int rc;

	(void)attrs_in;
	(void)parent_pre_attrs_out;
	(void)parent_post_attrs_out;

	if (swfshttp_obj_path(dir, dirpath, sizeof(dirpath)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	swfshttp_join(dirpath, name, child, sizeof(child));

	rc = swfshttp_http_mkdir(child);
	if (rc != 0)
		return err_from_neg(rc);

	st = swfshttp_stat_path(dir->exp, child, &m);
	if (FSAL_IS_ERROR(st))
		return st;

	return swfshttp_make_obj(dir->exp, child, &m, new_obj, attrs_out);
}

static fsal_status_t swfshttp_link(struct fsal_obj_handle *obj_hdl,
				   struct fsal_obj_handle *destdir_hdl,
				   const char *name,
				   struct fsal_attrlist *destdir_pre_attrs_out,
				   struct fsal_attrlist *destdir_post_attrs_out)
{
	(void)obj_hdl;
	(void)destdir_hdl;
	(void)name;
	(void)destdir_pre_attrs_out;
	(void)destdir_post_attrs_out;
	return fsalstat(ERR_FSAL_NOTSUPP, ENOTSUP);
}

static fsal_status_t swfshttp_readlink(struct fsal_obj_handle *obj_hdl,
				       utf8string *link_content, bool refresh)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	char path[PATH_MAX];
	struct swfshttp_meta m;
	fsal_status_t st;

	(void)refresh;

	if (obj_hdl->type != SYMBOLIC_LINK)
		return fsalstat(ERR_FSAL_INVAL, EINVAL);

	if (swfshttp_obj_path(o, path, sizeof(path)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	st = swfshttp_stat_path(o->exp, path, &m);
	if (FSAL_IS_ERROR(st))
		return st;

	if (m.symlink[0] == '\0')
		return fsalstat(ERR_FSAL_NOENT, ENOENT);

	copy_into_utf8string(link_content, m.symlink, (int)strlen(m.symlink));
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static int dir_has_entries(const char *path, bool *has)
{
	char *json = NULL;
	size_t len = 0;
	const char *eval = NULL;
	size_t elen = 0;
	int rc;

	*has = false;

	rc = swfshttp_http_list(path, NULL, 1, &json, &len);
	if (rc != 0)
		return rc;

	if (swfshttp_json_find(json, json + len, "Entries", &eval, &elen,
			       NULL) && elen > 0 && eval[0] == '[') {
		const char *p = eval + 1;
		const char *e = eval + elen;

		while (p < e && (*p == ' ' || *p == '\t' || *p == '\n' ||
				 *p == '\r'))
			p++;
		if (p < e && *p != ']')
			*has = true;
	}

	free(json);
	return 0;
}

static fsal_status_t swfshttp_unlink(struct fsal_obj_handle *dir_hdl,
				     struct fsal_obj_handle *obj_hdl,
				     const char *name,
				     struct fsal_attrlist *parent_pre_attrs_out,
				     struct fsal_attrlist *parent_post_attrs_out)
{
	struct swfshttp_obj *dir = swfshttp_obj_of(dir_hdl);
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	char dirpath[PATH_MAX], child[PATH_MAX];
	int rc;

	(void)parent_pre_attrs_out;
	(void)parent_post_attrs_out;

	if (swfshttp_obj_path(dir, dirpath, sizeof(dirpath)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	swfshttp_join(dirpath, name, child, sizeof(child));

	/* A lazily created file was never uploaded, so there is nothing to
	 * delete on the filer. */
	if (o->spool.pending_create) {
		pthread_mutex_lock(&o->spool.lock);
		o->spool.deleted = true;
		pthread_mutex_unlock(&o->spool.lock);
		swfshttp_map_remove(&dir->exp->map, o->ino);
		return fsalstat(ERR_FSAL_NO_ERROR, 0);
	}

	if (obj_hdl->type == DIRECTORY) {
		bool has;

		rc = dir_has_entries(child, &has);
		if (rc != 0)
			return err_from_neg(rc);
		if (has)
			return fsalstat(ERR_FSAL_NOTEMPTY, ENOTEMPTY);
	}

	rc = swfshttp_http_delete(child, obj_hdl->type == DIRECTORY);
	if (rc != 0)
		return err_from_neg(rc);

	/* Stop a later flush from recreating the file for a still-open,
	 * dirty object. */
	pthread_mutex_lock(&o->spool.lock);
	o->spool.deleted = true;
	pthread_mutex_unlock(&o->spool.lock);

	swfshttp_map_remove(&dir->exp->map, o->ino);
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfshttp_rename(struct fsal_obj_handle *obj_hdl,
				     struct fsal_obj_handle *olddir_hdl,
				     const char *old_name,
				     struct fsal_obj_handle *newdir_hdl,
				     const char *new_name,
				     struct fsal_attrlist *olddir_pre_attrs_out,
				     struct fsal_attrlist *olddir_post_attrs_out,
				     struct fsal_attrlist *newdir_pre_attrs_out,
				     struct fsal_attrlist *newdir_post_attrs_out)
{
	struct swfshttp_obj *olddir = swfshttp_obj_of(olddir_hdl);
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	char olddirpath[PATH_MAX], newdirpath[PATH_MAX];
	char oldpath[PATH_MAX], newpath[PATH_MAX];
	int rc;

	(void)olddir_pre_attrs_out;
	(void)olddir_post_attrs_out;
	(void)newdir_pre_attrs_out;
	(void)newdir_post_attrs_out;

	if (swfshttp_obj_path(olddir, olddirpath, sizeof(olddirpath)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	if (newdir_hdl == olddir_hdl)
		snprintf(newdirpath, sizeof(newdirpath), "%s", olddirpath);
	else if (swfshttp_obj_path(swfshttp_obj_of(newdir_hdl), newdirpath,
				   sizeof(newdirpath)) != 0)
		return fsalstat(ERR_FSAL_STALE, ESTALE);

	swfshttp_join(olddirpath, old_name, oldpath, sizeof(oldpath));
	swfshttp_join(newdirpath, new_name, newpath, sizeof(newpath));

	if (o->spool.pending_create) {
		/* The file is not on the filer yet, so only the local name
		 * mapping has to move. */
		swfshttp_map_rename(&olddir->exp->map, oldpath, newpath);
		return fsalstat(ERR_FSAL_NO_ERROR, 0);
	}

	rc = swfshttp_http_rename(oldpath, newpath);
	if (rc != 0)
		return err_from_neg(rc);

	swfshttp_map_rename(&olddir->exp->map, oldpath, newpath);
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfshttp_setattr2(struct fsal_obj_handle *obj_hdl,
				       bool bypass, struct state_t *state,
				       struct fsal_attrlist *attrib_set)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	fsal_status_t st;

	(void)bypass;
	(void)state;

	if ((attrib_set->valid_mask & ~(attrmask_t)ATTR_SIZE) != 0)
		return fsalstat(ERR_FSAL_NOTSUPP, ENOTSUP);

	if ((attrib_set->valid_mask & ATTR_SIZE) == 0)
		return fsalstat(ERR_FSAL_NO_ERROR, 0);

	pthread_mutex_lock(&o->spool.lock);

	if (attrib_set->filesize != 0) {
		pthread_mutex_unlock(&o->spool.lock);
		return fsalstat(ERR_FSAL_NOTSUPP, ENOTSUP);
	}

	/* Truncate to zero: throw away any base content and upload an empty
	 * file.  Nothing on the server is touched until the flush succeeds. */
	st = spool_discard(o);
	pthread_mutex_unlock(&o->spool.lock);
	if (FSAL_IS_ERROR(st))
		return st;

	return swfshttp_flush(o);
}

/* ------------------------------------------------------------------ */
/* I/O                                                                 */
/* ------------------------------------------------------------------ */

static void swfshttp_read2(struct fsal_obj_handle *obj_hdl, bool bypass,
			   fsal_async_cb done_cb, struct fsal_io_arg *read_arg,
			   void *caller_arg)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	char path[PATH_MAX];
	size_t total = 0;
	int i;
	fsal_status_t st = fsalstat(ERR_FSAL_NO_ERROR, 0);

	(void)bypass;

	if (read_arg->info != NULL) {
		done_cb(obj_hdl, fsalstat(ERR_FSAL_NOTSUPP, ENOTSUP), read_arg,
			caller_arg);
		return;
	}

	for (i = 0; i < read_arg->iov_count; i++)
		total += read_arg->iov[i].iov_len;

	read_arg->io_amount = 0;
	read_arg->end_of_file = false;

	if (total == 0) {
		done_cb(obj_hdl, st, read_arg, caller_arg);
		return;
	}

	pthread_mutex_lock(&o->spool.lock);

	if (o->spool.dirty && o->spool.fd >= 0) {
		uint64_t off = read_arg->offset;

		if (off >= o->spool.size) {
			read_arg->end_of_file = true;
			pthread_mutex_unlock(&o->spool.lock);
			done_cb(obj_hdl, st, read_arg, caller_arg);
			return;
		}

		for (i = 0; i < read_arg->iov_count && off < o->spool.size; i++) {
			size_t want = read_arg->iov[i].iov_len;
			size_t got = 0;

			if (want > o->spool.size - off)
				want = (size_t)(o->spool.size - off);
			while (got < want) {
				ssize_t r = pread(o->spool.fd,
						  (char *)read_arg->iov[i]
							  .iov_base +
							  got,
						  want - got, (off_t)(off + got));

				if (r < 0) {
					if (errno == EINTR)
						continue;
					st = posix2fsal_status(errno);
					break;
				}
				if (r == 0)
					break;
				got += (size_t)r;
			}
			read_arg->io_amount += got;
			off += got;
			if (FSAL_IS_ERROR(st))
				break;
		}

		if (off >= o->spool.size)
			read_arg->end_of_file = true;
	} else {
		char *tmp;
		size_t got = 0;
		bool eof = false;
		int rc;

		if (swfshttp_obj_path(o, path, sizeof(path)) != 0) {
			pthread_mutex_unlock(&o->spool.lock);
			done_cb(obj_hdl, fsalstat(ERR_FSAL_STALE, ESTALE),
				read_arg, caller_arg);
			return;
		}

		tmp = malloc(total > 0 ? total : 1);
		if (tmp == NULL) {
			pthread_mutex_unlock(&o->spool.lock);
			done_cb(obj_hdl, fsalstat(ERR_FSAL_NOMEM, ENOMEM),
				read_arg, caller_arg);
			return;
		}

		rc = swfshttp_http_get_range(path, read_arg->offset, total, tmp,
					     &got, &eof);
		if (rc != 0) {
			free(tmp);
			pthread_mutex_unlock(&o->spool.lock);
			done_cb(obj_hdl, err_from_neg(rc), read_arg, caller_arg);
			return;
		}

		{
			size_t off = 0;

			for (i = 0; i < read_arg->iov_count && off < got; i++) {
				size_t n = read_arg->iov[i].iov_len;

				if (n > got - off)
					n = got - off;
				memcpy(read_arg->iov[i].iov_base, tmp + off, n);
				off += n;
			}
		}
		free(tmp);
		read_arg->io_amount = got;
		read_arg->end_of_file = eof;
	}

	pthread_mutex_unlock(&o->spool.lock);

	done_cb(obj_hdl, st, read_arg, caller_arg);
}

static void swfshttp_write2(struct fsal_obj_handle *obj_hdl, bool bypass,
			    fsal_async_cb done_cb, struct fsal_io_arg *write_arg,
			    void *caller_arg)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	fsal_status_t st;
	uint64_t off = write_arg->offset;
	int i;

	(void)bypass;

	if (obj_hdl->type != REGULAR_FILE) {
		done_cb(obj_hdl, fsalstat(ERR_FSAL_INVAL, EINVAL), write_arg,
			caller_arg);
		return;
	}

	write_arg->io_amount = 0;

	pthread_mutex_lock(&o->spool.lock);

	st = spool_ensure_base(o);
	if (FSAL_IS_ERROR(st)) {
		pthread_mutex_unlock(&o->spool.lock);
		done_cb(obj_hdl, st, write_arg, caller_arg);
		return;
	}

	for (i = 0; i < write_arg->iov_count; i++) {
		size_t want = write_arg->iov[i].iov_len;
		size_t done = 0;

		while (done < want) {
			ssize_t r = pwrite(o->spool.fd,
					   (const char *)write_arg->iov[i]
						   .iov_base +
						   done,
					   want - done, (off_t)(off + done));

			if (r < 0) {
				if (errno == EINTR)
					continue;
				st = posix2fsal_status(errno);
				break;
			}
			if (r == 0)
				break;
			done += (size_t)r;
		}
		write_arg->io_amount += done;
		off += done;
		if (FSAL_IS_ERROR(st))
			break;
	}

	if (!FSAL_IS_ERROR(st)) {
		if (off > o->spool.size)
			o->spool.size = off;
		o->spool.dirty = true;
	}

	pthread_mutex_unlock(&o->spool.lock);

	done_cb(obj_hdl, st, write_arg, caller_arg);
}

static fsal_status_t swfshttp_commit2(struct fsal_obj_handle *obj_hdl,
				      off_t offset, size_t len)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);

	(void)offset;
	(void)len;

	return swfshttp_flush(o);
}

/* ------------------------------------------------------------------ */
/* Open / close                                                        */
/* ------------------------------------------------------------------ */

static struct swfshttp_state *swfshttp_state_of_or_null(struct state_t *state)
{
	return state != NULL ? swfshttp_state_of(state) : NULL;
}

static fsal_status_t swfshttp_open2(
	struct fsal_obj_handle *obj_hdl, struct state_t *state,
	fsal_openflags_t openflags, enum fsal_create_mode createmode,
	const char *name, struct fsal_attrlist *attrs_in,
	fsal_verifier_t verifier, struct fsal_obj_handle **new_obj,
	struct fsal_attrlist *attrs_out, bool *caller_perm_check,
	struct fsal_attrlist *parent_pre_attrs_out,
	struct fsal_attrlist *parent_post_attrs_out)
{
	struct swfshttp_obj *dir = swfshttp_obj_of(obj_hdl);
	struct swfshttp_obj *o = NULL;
	struct fsal_obj_handle *allocated = NULL;
	struct swfshttp_meta m;
	char dirpath[PATH_MAX], child[PATH_MAX];
	fsal_status_t st;
	bool created = false;
	bool have_meta = false;
	uint32_t create_mode = 0666;
	uint32_t create_uid = 0;
	uint32_t create_gid = 0;

	(void)verifier;
	(void)parent_pre_attrs_out;
	(void)parent_post_attrs_out;

	if (name == NULL) {
		o = dir;
	} else {
		if (swfshttp_obj_path(dir, dirpath, sizeof(dirpath)) != 0)
			return fsalstat(ERR_FSAL_STALE, ESTALE);
		swfshttp_join(dirpath, name, child, sizeof(child));

		if (attrs_in != NULL) {
			if ((attrs_in->valid_mask & ATTR_MODE) != 0)
				create_mode = attrs_in->mode & 07777;
			if ((attrs_in->valid_mask & ATTR_OWNER) != 0)
				create_uid = attrs_in->owner;
			if ((attrs_in->valid_mask & ATTR_GROUP) != 0)
				create_gid = attrs_in->group;
		}

		st = swfshttp_stat_path(dir->exp, child, &m);
		if (!FSAL_IS_ERROR(st)) {
			have_meta = true;
			/* We cannot verify an exclusive create verifier, so
			 * report EEXIST rather than silently accepting a
			 * replayed create. */
			if (createmode == FSAL_GUARDED ||
			    createmode >= FSAL_EXCLUSIVE)
				return fsalstat(ERR_FSAL_EXIST, EEXIST);
		} else {
			if (st.major != ERR_FSAL_NOENT ||
			    createmode == FSAL_NO_CREATE)
				return st;

			/* Lazy create: take a session id and an empty spool
			 * now; the filer object is created by the first
			 * upload.  This takes the synchronous create round
			 * trip off the OPEN path. */
			uint64_t id = swfshttp_resolve_id(dir->exp, child, 0);

			o = swfshttp_obj_alloc(dir->exp, id, REGULAR_FILE,
					       child);
			allocated = &o->obj;
			pthread_mutex_lock(&o->spool.lock);
			st = spool_discard(o);
			if (!FSAL_IS_ERROR(st)) {
				o->spool.pending_create = true;
				o->spool.mode = create_mode;
				o->spool.uid = create_uid;
				o->spool.gid = create_gid;
			}
			pthread_mutex_unlock(&o->spool.lock);
			if (FSAL_IS_ERROR(st))
				goto out_release;
			created = true;
		}

		if (!created) {
			st = swfshttp_make_obj(dir->exp, m.fullpath, &m,
					       &allocated, NULL);
			if (FSAL_IS_ERROR(st))
				return st;
			o = swfshttp_obj_of(allocated);
		}
	}

	if (openflags & FSAL_O_WRITE)
		openflags |= FSAL_O_READ;

	if (state != NULL) {
		struct swfshttp_state *stt = swfshttp_state_of(state);
		fsal_openflags_t old = stt->openflags;

		st = check_share_conflict_and_update_locked(
			&o->obj, &o->spool.share, old, openflags, false);
		if (FSAL_IS_ERROR(st))
			goto out_release;

		if (old == FSAL_O_CLOSED && openflags != FSAL_O_CLOSED)
			o->spool.open_count++;
		stt->obj = o;
		stt->openflags = openflags;
	} else {
		pthread_mutex_lock(&o->spool.lock);
		if (o->spool.openflags == FSAL_O_CLOSED &&
		    openflags != FSAL_O_CLOSED)
			o->spool.open_count++;
		o->spool.openflags = openflags;
		pthread_mutex_unlock(&o->spool.lock);
	}

	if (!created && (openflags & FSAL_O_TRUNC) != 0) {
		pthread_mutex_lock(&o->spool.lock);
		st = spool_discard(o);
		pthread_mutex_unlock(&o->spool.lock);
		if (FSAL_IS_ERROR(st))
			goto out_release;
	}

	*new_obj = &o->obj;
	*caller_perm_check = !created;

	if (attrs_out != NULL) {
		if (o->spool.pending_create)
			fill_synth_attrs(o, attrs_out);
		else if (have_meta)
			swfshttp_fill_attrs(dir->exp, &m, o->ino, attrs_out);
		else
			st = swfshttp_getattrs(&o->obj, attrs_out);
		if (FSAL_IS_ERROR(st))
			goto out_release;
	}

	return fsalstat(ERR_FSAL_NO_ERROR, 0);

out_release:
	if (allocated != NULL) {
		/* A lazily created file that never reached the filer must not
		 * be resurrected by release-time flushing. */
		if (created) {
			pthread_mutex_lock(&o->spool.lock);
			o->spool.dirty = false;
			o->spool.deleted = true;
			pthread_mutex_unlock(&o->spool.lock);
			swfshttp_map_remove(&dir->exp->map, o->ino);
		}
		allocated->obj_ops->release(allocated);
	}
	return st;
}

static fsal_openflags_t swfshttp_status2(struct fsal_obj_handle *obj_hdl,
					 struct state_t *state)
{
	if (state != NULL)
		return swfshttp_state_of(state)->openflags;
	return swfshttp_obj_of(obj_hdl)->spool.openflags;
}

static fsal_status_t swfshttp_reopen2(struct fsal_obj_handle *obj_hdl,
				      struct state_t *state,
				      fsal_openflags_t openflags)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	struct swfshttp_state *stt = swfshttp_state_of_or_null(state);
	fsal_openflags_t old = stt != NULL ? stt->openflags
					   : o->spool.openflags;
	fsal_status_t st;

	if (openflags & FSAL_O_WRITE)
		openflags |= FSAL_O_READ;

	st = check_share_conflict_and_update_locked(&o->obj, &o->spool.share,
						    old, openflags, false);
	if (FSAL_IS_ERROR(st))
		return st;

	if (stt != NULL) {
		if (old == FSAL_O_CLOSED && openflags != FSAL_O_CLOSED)
			o->spool.open_count++;
		stt->obj = o;
		stt->openflags = openflags;
	} else {
		if (old == FSAL_O_CLOSED && openflags != FSAL_O_CLOSED)
			o->spool.open_count++;
		o->spool.openflags = openflags;
	}
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfshttp_close2(struct fsal_obj_handle *obj_hdl,
				     struct state_t *state)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	struct swfshttp_state *stt = swfshttp_state_of(state);
	fsal_status_t st;
	bool last;

	st = swfshttp_flush(o);
	if (FSAL_IS_ERROR(st))
		return st;

	if (stt->openflags != FSAL_O_CLOSED) {
		update_share_counters_locked(&o->obj, &o->spool.share,
					     stt->openflags, FSAL_O_CLOSED);
		stt->openflags = FSAL_O_CLOSED;
	}

	pthread_mutex_lock(&o->spool.lock);
	last = (o->spool.open_count > 0 && --o->spool.open_count == 0);
	if (last && o->spool.fd >= 0) {
		close(o->spool.fd);
		o->spool.fd = -1;
		o->spool.loaded = false;
		o->spool.dirty = false;
	}
	pthread_mutex_unlock(&o->spool.lock);

	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

static fsal_status_t swfshttp_close(struct fsal_obj_handle *obj_hdl)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);
	fsal_status_t st = swfshttp_flush(o);

	if (FSAL_IS_ERROR(st))
		return st;

	pthread_mutex_lock(&o->spool.lock);
	if (o->spool.openflags != FSAL_O_CLOSED) {
		o->spool.openflags = FSAL_O_CLOSED;
		if (o->spool.open_count > 0)
			o->spool.open_count--;
	}
	pthread_mutex_unlock(&o->spool.lock);
	return fsalstat(ERR_FSAL_NO_ERROR, 0);
}

/* ------------------------------------------------------------------ */
/* Handle ops                                                          */
/* ------------------------------------------------------------------ */

static fsal_status_t swfshttp_handle_to_wire(
	const struct fsal_obj_handle *obj_hdl, fsal_digesttype_t output_type,
	struct gsh_buffdesc *fh_desc)
{
	const struct swfshttp_obj *o = container_of(obj_hdl,
						    const struct swfshttp_obj,
						    obj);

	switch (output_type) {
	case FSAL_DIGEST_NFSV4:
		if (fh_desc->len < o->wire_len || o->wire_len == 0)
			return fsalstat(ERR_FSAL_TOOSMALL, 0);
		memcpy(fh_desc->addr, o->wire, o->wire_len);
		fh_desc->len = o->wire_len;
		return fsalstat(ERR_FSAL_NO_ERROR, 0);
	default:
		return fsalstat(ERR_FSAL_SERVERFAULT, 0);
	}
}

static void swfshttp_handle_to_key(struct fsal_obj_handle *obj_hdl,
				   struct gsh_buffdesc *fh_desc)
{
	struct swfshttp_obj *o = swfshttp_obj_of(obj_hdl);

	fh_desc->addr = o->wire;
	fh_desc->len = o->wire_len;
}

void swfshttp_handle_ops_init(struct fsal_obj_ops *ops)
{
	fsal_default_obj_ops_init(ops);

	ops->release = swfshttp_release;
	ops->merge = swfshttp_merge;
	ops->lookup = swfshttp_lookup;
	ops->readdir = swfshttp_readdir;
	ops->mkdir = swfshttp_mkdir;
	ops->link = swfshttp_link;
	ops->readlink = swfshttp_readlink;
	ops->getattrs = swfshttp_getattrs;
	ops->setattr2 = swfshttp_setattr2;
	ops->rename = swfshttp_rename;
	ops->unlink = swfshttp_unlink;
	ops->close = swfshttp_close;
	ops->open2 = swfshttp_open2;
	ops->status2 = swfshttp_status2;
	ops->reopen2 = swfshttp_reopen2;
	ops->read2 = swfshttp_read2;
	ops->write2 = swfshttp_write2;
	ops->commit2 = swfshttp_commit2;
	ops->close2 = swfshttp_close2;
	ops->handle_to_wire = swfshttp_handle_to_wire;
	ops->handle_to_key = swfshttp_handle_to_key;
}
