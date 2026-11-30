/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfshttp_int.h - SeaweedFS HTTP FSAL internals
 *
 * This FSAL talks to the SeaweedFS filer HTTP API directly.  It does not use
 * weed mount / FUSE and does not share the VFS object model.
 */

#ifndef SWFSHTTP_INT_H
#define SWFSHTTP_INT_H

#include "config.h"

#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#include "fsal.h"
#include "fsal_api.h"
#include "fsal_types.h"
#include "sal_data.h"
#include "FSAL/fsal_init.h"
#include "gsh_list.h"

#define SWFSHTTP_NAME "SWFSHTTP"
#define SWFSHTTP_UUID_SIZE 16
#define SWFSHTTP_OBJID_SIZE 16

/* Wire file handle formats:
 *   v1: version(1) flags(1) cluster_uuid(16) objid(8)                      = 36
 *   v2: version(1) flags(1) cluster_uuid(16) objid(8) pathlen(2,BE) path   = 28 + pathlen
 * v2 embeds the filer path so that any gateway of the same cluster can
 * resolve the handle without a shared id->path map. */
#define SWFSHTTP_HANDLE_V1_SIZE 36
#define SWFSHTTP_HANDLE_V2_HDR 28
#define SWFSHTTP_HANDLE_V2_PATH_MAX 96
#define SWFSHTTP_HANDLE_MAX (SWFSHTTP_HANDLE_V2_HDR + SWFSHTTP_HANDLE_V2_PATH_MAX)

/* Synthetic ids for objects that have no filer inode yet.  Filer inodes are
 * positive int64 values, so the top bit is free. */
#define SWFSHTTP_SYNTHETIC_ID 0x8000000000000000ULL

/* SeaweedFS Go FileMode bits (see os.FileMode). */
#define SWFSHTTP_MODE_DIR 0x80000000u
#define SWFSHTTP_MODE_SYMLINK 0x08000000u
#define SWFSHTTP_MODE_DEVICE 0x04000000u
#define SWFSHTTP_MODE_NAMEDPIPE 0x02000000u
#define SWFSHTTP_MODE_SOCKET 0x01000000u
#define SWFSHTTP_MODE_SETUID 0x00800000u
#define SWFSHTTP_MODE_SETGID 0x00400000u
#define SWFSHTTP_MODE_CHARDEV 0x00200000u
#define SWFSHTTP_MODE_STICKY 0x00100000u

struct swfshttp_module {
	struct fsal_module fsal;
	struct fsal_obj_ops handle_ops;

	/* String parameters must be char * because the ganesha config parser
	 * stores them as heap allocated pointers. */
	char *filer_url;
	char *cluster_uuid;
	uint8_t cluster_bytes[SWFSHTTP_UUID_SIZE];
	uint64_t fsid_major;
	char *spool_dir;
	uint32_t io_timeout;
};

extern struct swfshttp_module SWFSHTTP;

/* ------------------------------------------------------------------ */
/* inode -> path map                                                   */
/* ------------------------------------------------------------------ */

struct swfshttp_path_ent {
	struct swfshttp_path_ent *next;
	uint64_t ino;
	char *path;
};

#define SWFSHTTP_PATH_BUCKETS 65536

struct swfshttp_pathmap {
	pthread_rwlock_t lock;
	struct swfshttp_path_ent **buckets; /* id -> path */
	struct swfshttp_path_ent **rev;     /* path -> id (ent->ino holds id) */
};

/* ------------------------------------------------------------------ */
/* Export                                                              */
/* ------------------------------------------------------------------ */

struct swfshttp_export {
	struct fsal_export export;
	struct swfshttp_module *module;
	char root_path[PATH_MAX];
	uint64_t root_ino;
	struct swfshttp_pathmap map;
};

/* ------------------------------------------------------------------ */
/* Object                                                              */
/* ------------------------------------------------------------------ */

struct swfshttp_spool {
	pthread_mutex_t lock;
	int fd;
	bool dirty;      /* spool holds data that must be uploaded */
	bool loaded;     /* spool contains the full current file content */
	uint64_t size;   /* logical size of the spool content */
	uint32_t mode;   /* POSIX mode to keep across rewrites */
	uint32_t uid;
	uint32_t gid;
	bool pending_create; /* file does not exist on the filer yet */
	bool deleted;        /* unlinked; flushing must not resurrect it */
	fsal_openflags_t openflags;
	uint32_t open_count;
	struct fsal_share share;
};

struct swfshttp_obj {
	struct fsal_obj_handle obj; /* must stay first */
	struct swfshttp_export *exp;
	uint64_t ino;
	struct swfshttp_spool spool;
	uint8_t wire[SWFSHTTP_HANDLE_MAX];
	size_t wire_len;
};

static inline struct swfshttp_obj *swfshttp_obj_of(struct fsal_obj_handle *h)
{
	return container_of(h, struct swfshttp_obj, obj);
}

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

struct swfshttp_state {
	struct state_t state;
	struct swfshttp_obj *obj;
	fsal_openflags_t openflags;
};

static inline struct swfshttp_state *swfshttp_state_of(struct state_t *s)
{
	return container_of(s, struct swfshttp_state, state);
}

/* ------------------------------------------------------------------ */
/* Metadata                                                            */
/* ------------------------------------------------------------------ */

struct swfshttp_meta {
	char fullpath[PATH_MAX];
	char symlink[PATH_MAX];
	uint64_t inode;
	uint64_t size;
	uint32_t mode;
	uint32_t uid;
	uint32_t gid;
	struct timespec mtime;
	struct timespec crtime;
	struct timespec atime;
	bool has_inode;
	bool has_mode;
};

/* ------------------------------------------------------------------ */
/* swfshttp_json.c                                                     */
/* ------------------------------------------------------------------ */

typedef bool (*swfshttp_member_cb)(const char *key, size_t keylen,
				   const char *val, size_t vallen,
				   bool is_string, void *arg);

/* Iterate the members of the JSON object spanning [p, e). */
int swfshttp_json_obj_foreach(const char *p, const char *e,
			      swfshttp_member_cb cb, void *arg);

/* Iterate the elements of the JSON array spanning [p, e). */
int swfshttp_json_arr_foreach(const char *p, const char *e,
			      swfshttp_member_cb cb, void *arg);

/* Find a top level member in [p, e). */
bool swfshttp_json_find(const char *p, const char *e, const char *key,
			const char **val, size_t *vallen, bool *is_string);

int swfshttp_meta_parse(const char *json, size_t len, struct swfshttp_meta *m);

/* ------------------------------------------------------------------ */
/* swfshttp_http.c                                                     */
/* ------------------------------------------------------------------ */

int swfshttp_http_global_init(void);
void swfshttp_http_global_fini(void);

int swfshttp_http_get_meta(const char *path, char **json, size_t *len);
int swfshttp_http_get_range(const char *path, uint64_t offset, size_t len,
			    void *buf, size_t *got, bool *eof);
int swfshttp_http_get_to_fd(const char *path, int fd, uint64_t *size);
int swfshttp_http_put_fd(const char *path, int fd, uint64_t len, uint32_t mode,
			 bool exists);
int swfshttp_http_mkdir(const char *path);
int swfshttp_http_delete(const char *path, bool isdir);
int swfshttp_http_rename(const char *oldpath, const char *newpath);
int swfshttp_http_list(const char *dir, const char *lastname, size_t limit,
		       char **json, size_t *len);

/* ------------------------------------------------------------------ */
/* swfshttp_path.c                                                     */
/* ------------------------------------------------------------------ */

int swfshttp_map_init(struct swfshttp_pathmap *m);
void swfshttp_map_destroy(struct swfshttp_pathmap *m);
int swfshttp_map_get(struct swfshttp_pathmap *m, uint64_t ino, char *out,
		     size_t outlen);
int swfshttp_map_id_for_path(struct swfshttp_pathmap *m, const char *path,
			     uint64_t *id);
int swfshttp_map_put(struct swfshttp_pathmap *m, uint64_t ino,
		     const char *path);
void swfshttp_map_remove(struct swfshttp_pathmap *m, uint64_t ino);
void swfshttp_map_rename(struct swfshttp_pathmap *m, const char *oldpath,
			 const char *newpath);
uint64_t swfshttp_map_new_id(void);

/* ------------------------------------------------------------------ */
/* helpers shared across the module                                    */
/* ------------------------------------------------------------------ */

struct swfshttp_export *swfshttp_export_of(struct fsal_export *exp);
uint64_t swfshttp_fsid_major(void);

void swfshttp_join(const char *dir, const char *name, char *out, size_t outlen);
const char *swfshttp_basename(const char *path);
object_file_type_t swfshttp_mode_to_type(uint32_t mode);
uint32_t swfshttp_mode_to_posix(uint32_t mode);

int swfshttp_obj_path(struct swfshttp_obj *o, char *out, size_t outlen);

/* Allocates an object.  path may be NULL for objects whose location is not
 * known yet (it is then resolved lazily from the map). */
struct swfshttp_obj *swfshttp_obj_alloc(struct swfshttp_export *exp,
					uint64_t ino, object_file_type_t type,
					const char *path);
void swfshttp_fill_attrs(struct swfshttp_export *exp,
			 const struct swfshttp_meta *m, uint64_t id,
			 struct fsal_attrlist *attrs);
uint64_t swfshttp_resolve_id(struct swfshttp_export *exp, const char *path,
			     uint64_t filer_ino);
fsal_status_t swfshttp_stat_path(struct swfshttp_export *exp, const char *path,
				 struct swfshttp_meta *m);
fsal_status_t swfshttp_make_obj(struct swfshttp_export *exp, const char *path,
				const struct swfshttp_meta *m,
				struct fsal_obj_handle **handle,
				struct fsal_attrlist *attrs_out);
fsal_status_t swfshttp_flush(struct swfshttp_obj *o);

/* Encode a v2 handle when path fits in SWFSHTTP_HANDLE_V2_PATH_MAX,
 * otherwise fall back to the v1 (id only) format.  Returns the length. */
int swfshttp_handle_encode(const uint8_t uuid[SWFSHTTP_UUID_SIZE], uint64_t ino,
			   const char *path, uint8_t *out, size_t outlen);
/* Decode either v1 or v2.  For v2, path_out receives the embedded path
 * (may be NULL). */
int swfshttp_handle_decode(const uint8_t uuid[SWFSHTTP_UUID_SIZE],
			   const void *buf, size_t len, uint64_t *ino,
			   char *path_out, size_t path_outlen);

void swfshttp_handle_ops_init(struct fsal_obj_ops *ops);

/* ------------------------------------------------------------------ */
/* swfshttp_export.c                                                   */
/* ------------------------------------------------------------------ */

fsal_status_t swfshttp_create_export(struct fsal_module *fsal_hdl,
				     void *parse_node,
				     struct config_error_type *err_type,
				     const struct fsal_up_vector *up_ops);

fsal_status_t swfshttp_update_export(struct fsal_module *fsal_hdl,
				     void *parse_node,
				     struct config_error_type *err_type,
				     struct fsal_export *original,
				     struct fsal_module *updated_super);

#endif /* SWFSHTTP_INT_H */
