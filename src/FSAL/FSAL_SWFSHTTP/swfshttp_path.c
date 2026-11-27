/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfshttp_path.c - bidirectional object id <-> filer path mapping
 *
 * Wire handles carry a 64 bit object id.  The filer HTTP API addresses files
 * by path, so the gateway keeps two maps:
 *
 *   id   -> path   to resolve a handle
 *   path -> id     to keep one identity per path, including files that were
 *                  created lazily and therefore have no filer inode yet
 *
 * Object ids normally come from the filer inode.  Lazily created files get a
 * synthetic id with the top bit set (filer inodes are positive int64) until
 * the file is uploaded.  Ids are local to this gateway session; a handle from
 * a previous incarnation of the gateway resolves to ESTALE.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "swfshttp_int.h"

#define SWFSHTTP_PATH_BUCKETS_BITS 16
#define SWFSHTTP_REV_BUCKETS_BITS 16

static uint64_t synthetic_counter;

uint64_t swfshttp_map_new_id(void)
{
	uint64_t v = __atomic_add_fetch(&synthetic_counter, 1,
					__ATOMIC_RELAXED);

	return SWFSHTTP_SYNTHETIC_ID | (v & 0x7fffffffffffffffULL);
}

static unsigned int id_bucket(uint64_t ino)
{
	ino ^= ino >> 33;
	ino *= 0xff51afd7ed558ccdULL;
	ino ^= ino >> 33;
	return (unsigned int)(ino & ((1u << SWFSHTTP_PATH_BUCKETS_BITS) - 1));
}

static unsigned int path_bucket(const char *path)
{
	uint64_t h = 1469598103934665603ULL;

	for (; *path != '\0'; path++) {
		h ^= (unsigned char)*path;
		h *= 1099511628211ULL;
	}
	return (unsigned int)(h & ((1u << SWFSHTTP_REV_BUCKETS_BITS) - 1));
}

int swfshttp_map_init(struct swfshttp_pathmap *m)
{
	m->buckets = calloc(1u << SWFSHTTP_PATH_BUCKETS_BITS,
			    sizeof(*m->buckets));
	m->rev = calloc(1u << SWFSHTTP_REV_BUCKETS_BITS, sizeof(*m->rev));
	if (m->buckets == NULL || m->rev == NULL) {
		free(m->buckets);
		free(m->rev);
		m->buckets = NULL;
		m->rev = NULL;
		return -ENOMEM;
	}
	return pthread_rwlock_init(&m->lock, NULL);
}

static void free_list(struct swfshttp_path_ent *e)
{
	while (e != NULL) {
		struct swfshttp_path_ent *next = e->next;

		free(e->path);
		free(e);
		e = next;
	}
}

void swfshttp_map_destroy(struct swfshttp_pathmap *m)
{
	unsigned int i;

	if (m->buckets == NULL)
		return;

	for (i = 0; i < (1u << SWFSHTTP_PATH_BUCKETS_BITS); i++)
		free_list(m->buckets[i]);
	for (i = 0; i < (1u << SWFSHTTP_REV_BUCKETS_BITS); i++)
		free_list(m->rev[i]);

	free(m->buckets);
	free(m->rev);
	m->buckets = NULL;
	m->rev = NULL;
	pthread_rwlock_destroy(&m->lock);
}

int swfshttp_map_get(struct swfshttp_pathmap *m, uint64_t ino, char *out,
		     size_t outlen)
{
	struct swfshttp_path_ent *e;
	int rc = -ENOENT;

	pthread_rwlock_rdlock(&m->lock);
	for (e = m->buckets[id_bucket(ino)]; e != NULL; e = e->next) {
		if (e->ino == ino) {
			snprintf(out, outlen, "%s", e->path);
			rc = 0;
			break;
		}
	}
	pthread_rwlock_unlock(&m->lock);
	return rc;
}

int swfshttp_map_id_for_path(struct swfshttp_pathmap *m, const char *path,
			     uint64_t *id)
{
	struct swfshttp_path_ent *e;
	int rc = -ENOENT;

	pthread_rwlock_rdlock(&m->lock);
	for (e = m->rev[path_bucket(path)]; e != NULL; e = e->next) {
		if (strcmp(e->path, path) == 0) {
			*id = e->ino;
			rc = 0;
			break;
		}
	}
	pthread_rwlock_unlock(&m->lock);
	return rc;
}

/* caller holds the write lock */
static void rev_remove_locked(struct swfshttp_pathmap *m, const char *path)
{
	struct swfshttp_path_ent **pp;
	struct swfshttp_path_ent *e;
	unsigned int b = path_bucket(path);

	for (pp = &m->rev[b]; *pp != NULL;) {
		e = *pp;
		if (strcmp(e->path, path) == 0) {
			*pp = e->next;
			free(e->path);
			free(e);
		} else {
			pp = &e->next;
		}
	}
}

/* caller holds the write lock */
static int rev_insert_locked(struct swfshttp_pathmap *m, uint64_t id,
			     const char *path)
{
	struct swfshttp_path_ent *e;
	unsigned int b = path_bucket(path);

	e = malloc(sizeof(*e));
	if (e == NULL)
		return -ENOMEM;
	e->path = strdup(path);
	if (e->path == NULL) {
		free(e);
		return -ENOMEM;
	}
	e->ino = id;
	e->next = m->rev[b];
	m->rev[b] = e;
	return 0;
}

int swfshttp_map_put(struct swfshttp_pathmap *m, uint64_t ino, const char *path)
{
	struct swfshttp_path_ent *e;
	unsigned int b = id_bucket(ino);
	int rc = 0;

	pthread_rwlock_wrlock(&m->lock);

	for (e = m->buckets[b]; e != NULL; e = e->next) {
		if (e->ino == ino)
			break;
	}

	if (e != NULL) {
		if (strcmp(e->path, path) != 0) {
			char *np = strdup(path);

			if (np == NULL) {
				pthread_rwlock_unlock(&m->lock);
				return -ENOMEM;
			}
			rev_remove_locked(m, e->path);
			free(e->path);
			e->path = np;
		}
	} else {
		e = malloc(sizeof(*e));
		if (e == NULL) {
			pthread_rwlock_unlock(&m->lock);
			return -ENOMEM;
		}
		e->path = strdup(path);
		if (e->path == NULL) {
			free(e);
			pthread_rwlock_unlock(&m->lock);
			return -ENOMEM;
		}
		e->ino = ino;
		e->next = m->buckets[b];
		m->buckets[b] = e;
	}

	/* Make sure the reverse map has exactly one entry for this path. */
	rev_remove_locked(m, path);
	rc = rev_insert_locked(m, ino, path);

	pthread_rwlock_unlock(&m->lock);
	return rc;
}

void swfshttp_map_remove(struct swfshttp_pathmap *m, uint64_t ino)
{
	struct swfshttp_path_ent **pp;
	unsigned int b = id_bucket(ino);

	pthread_rwlock_wrlock(&m->lock);
	for (pp = &m->buckets[b]; *pp != NULL; pp = &(*pp)->next) {
		if ((*pp)->ino == ino) {
			struct swfshttp_path_ent *e = *pp;

			*pp = e->next;
			rev_remove_locked(m, e->path);
			free(e->path);
			free(e);
			break;
		}
	}
	pthread_rwlock_unlock(&m->lock);
}

static void rebuild_rev_locked(struct swfshttp_pathmap *m)
{
	unsigned int i;

	for (i = 0; i < (1u << SWFSHTTP_REV_BUCKETS_BITS); i++) {
		free_list(m->rev[i]);
		m->rev[i] = NULL;
	}

	for (i = 0; i < (1u << SWFSHTTP_PATH_BUCKETS_BITS); i++) {
		struct swfshttp_path_ent *e;

		for (e = m->buckets[i]; e != NULL; e = e->next) {
			/* A rename can leave two ids pointing at the same path;
			 * keep the reverse map one-to-one. */
			rev_remove_locked(m, e->path);
			(void)rev_insert_locked(m, e->ino, e->path);
		}
	}
}

void swfshttp_map_rename(struct swfshttp_pathmap *m, const char *oldpath,
			 const char *newpath)
{
	size_t olen = strlen(oldpath);
	unsigned int i;

	pthread_rwlock_wrlock(&m->lock);
	for (i = 0; i < (1u << SWFSHTTP_PATH_BUCKETS_BITS); i++) {
		struct swfshttp_path_ent *e;

		for (e = m->buckets[i]; e != NULL; e = e->next) {
			char *np = NULL;

			if (strcmp(e->path, oldpath) == 0) {
				np = strdup(newpath);
			} else if (strncmp(e->path, oldpath, olen) == 0 &&
				   e->path[olen] == '/') {
				size_t nlen = strlen(newpath) +
					      strlen(e->path + olen) + 1;

				np = malloc(nlen);
				if (np != NULL)
					snprintf(np, nlen, "%s%s", newpath,
						 e->path + olen);
			}

			if (np != NULL) {
				free(e->path);
				e->path = np;
			}
		}
	}
	rebuild_rev_locked(m);
	pthread_rwlock_unlock(&m->lock);
}
