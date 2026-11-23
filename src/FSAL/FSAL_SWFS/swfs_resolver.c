/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfs_resolver.c - object id to namespace path resolution
 */

#include "config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "swfs_resolver.h"

#define SWFS_DEFAULT_XATTR "user.seaweedfs.nfs_object_id"
#define SWFS_HTTP_TIMEOUT_SEC 2

struct swfs_resolver_config {
	char xattr_name[256];
	uint8_t cluster_uuid[SWFS_CLUSTER_UUID_SIZE];
	char url[512];
	bool verify_object_id;
};

struct swfs_cache_entry {
	struct swfs_object_id id;
	char *relpath;
	struct swfs_cache_entry *next;
};

static struct swfs_resolver_config cfg = {
	.xattr_name = SWFS_DEFAULT_XATTR,
	.verify_object_id = true,
};

static pthread_rwlock_t cache_lock = PTHREAD_RWLOCK_INITIALIZER;
static struct swfs_cache_entry *cache_head;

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

static int parse_cluster_uuid(const char *hex, uint8_t *out)
{
	size_t i, len;

	if (hex == NULL || hex[0] == '\0')
		return -EINVAL;

	len = strlen(hex);
	if (len != SWFS_CLUSTER_UUID_SIZE * 2)
		return -EINVAL;

	for (i = 0; i < SWFS_CLUSTER_UUID_SIZE; i++) {
		int hi = hexval(hex[i * 2]);
		int lo = hexval(hex[i * 2 + 1]);

		if (hi < 0 || lo < 0)
			return -EINVAL;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

void swfs_resolver_configure(const char *cluster_uuid_hex, const char *url,
			     bool verify_object_id)
{
	memset(cfg.cluster_uuid, 0, sizeof(cfg.cluster_uuid));

	if (parse_cluster_uuid(cluster_uuid_hex, cfg.cluster_uuid) != 0) {
		/* An unset cluster UUID would let handles cross clusters. */
		memset(cfg.cluster_uuid, 0, sizeof(cfg.cluster_uuid));
	}

	snprintf(cfg.url, sizeof(cfg.url), "%s", url != NULL ? url : "");
	cfg.verify_object_id = verify_object_id;
}

void swfs_resolver_set_xattr(const char *xattr_name)
{
	if (xattr_name == NULL || xattr_name[0] == '\0')
		return;

	snprintf(cfg.xattr_name, sizeof(cfg.xattr_name), "%s", xattr_name);
}

const uint8_t *swfs_resolver_cluster_uuid(void)
{
	return cfg.cluster_uuid;
}

const char *swfs_resolver_xattr_name(void)
{
	return cfg.xattr_name;
}

bool swfs_resolver_verify_object_id(void)
{
	return cfg.verify_object_id;
}

int swfs_resolver_remember(const struct swfs_object_id *id,
			   const char *relpath)
{
	struct swfs_cache_entry *entry;
	char *copy;

	if (id == NULL || relpath == NULL)
		return -EINVAL;

	copy = strdup(relpath);
	if (copy == NULL)
		return -ENOMEM;

	pthread_rwlock_wrlock(&cache_lock);
	for (entry = cache_head; entry != NULL; entry = entry->next) {
		if (swfs_object_id_equal(&entry->id, id)) {
			char *old = entry->relpath;

			entry->relpath = copy;
			pthread_rwlock_unlock(&cache_lock);
			free(old);
			return 0;
		}
	}

	entry = calloc(1, sizeof(*entry));
	if (entry == NULL) {
		pthread_rwlock_unlock(&cache_lock);
		free(copy);
		return -ENOMEM;
	}
	entry->id = *id;
	entry->relpath = copy;
	entry->next = cache_head;
	cache_head = entry;
	pthread_rwlock_unlock(&cache_lock);

	return 0;
}

void swfs_resolver_forget(const struct swfs_object_id *id)
{
	struct swfs_cache_entry **link;

	if (id == NULL)
		return;

	pthread_rwlock_wrlock(&cache_lock);
	for (link = &cache_head; *link != NULL; link = &(*link)->next) {
		struct swfs_cache_entry *entry = *link;

		if (swfs_object_id_equal(&entry->id, id)) {
			*link = entry->next;
			pthread_rwlock_unlock(&cache_lock);
			free(entry->relpath);
			free(entry);
			return;
		}
	}
	pthread_rwlock_unlock(&cache_lock);
}

static int cache_get(const struct swfs_object_id *id, char *out, size_t outlen)
{
	struct swfs_cache_entry *entry;
	int ret = -ENOENT;

	pthread_rwlock_rdlock(&cache_lock);
	for (entry = cache_head; entry != NULL; entry = entry->next) {
		if (swfs_object_id_equal(&entry->id, id)) {
			if (strlen(entry->relpath) < outlen) {
				strcpy(out, entry->relpath);
				ret = 0;
			} else {
				ret = -ENAMETOOLONG;
			}
			break;
		}
	}
	pthread_rwlock_unlock(&cache_lock);

	return ret;
}

/* Read a full HTTP/1.0 response body, returning 0 on a 200 reply. */
static int http_fetch_path(const char *objid_hex, char *out, size_t outlen)
{
	const char *url = cfg.url;
	const char *p, *host_begin, *host_end, *path;
	char host[256], port[16], request[4096], response[4096];
	struct addrinfo hints, *res = NULL;
	struct timeval tv = { SWFS_HTTP_TIMEOUT_SEC, 0 };
	size_t used = 0, body_off = 0;
	int fd = -1, ret = -EAGAIN;

	if (url[0] == '\0')
		return -ENOENT;

	if (strncmp(url, "http://", 7) != 0)
		return -EINVAL;

	p = url + 7;
	host_begin = p;
	host_end = strchr(p, '/');
	if (host_end == NULL) {
		host_end = p + strlen(p);
		path = "/";
	} else {
		path = host_end;
	}

	{
		const char *colon = memchr(host_begin, ':', host_end - host_begin);

		if (colon != NULL) {
			size_t hostlen = colon - host_begin;

			if (hostlen >= sizeof(host))
				return -EINVAL;
			memcpy(host, host_begin, hostlen);
			host[hostlen] = '\0';
			snprintf(port, sizeof(port), "%.*s",
				 (int)(host_end - colon - 1), colon + 1);
		} else {
			size_t hostlen = host_end - host_begin;

			if (hostlen >= sizeof(host))
				return -EINVAL;
			memcpy(host, host_begin, hostlen);
			host[hostlen] = '\0';
			snprintf(port, sizeof(port), "80");
		}
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port, &hints, &res) != 0)
		return -EAGAIN;

	fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (fd < 0) {
		ret = -EAGAIN;
		goto out;
	}
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
		ret = -EAGAIN;
		goto out;
	}

	if (snprintf(request, sizeof(request),
		     "GET %s%s%s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
		     path, path[strlen(path) - 1] == '/' ? "" : "/", objid_hex,
		     host) >= (int)sizeof(request)) {
		ret = -EINVAL;
		goto out;
	}

	if (send(fd, request, strlen(request), 0) != (ssize_t)strlen(request)) {
		ret = -EAGAIN;
		goto out;
	}

	while (used < sizeof(response) - 1) {
		ssize_t n = recv(fd, response + used, sizeof(response) - 1 - used,
				 0);

		if (n <= 0)
			break;
		used += n;
	}
	response[used] = '\0';

	if (strncmp(response, "HTTP/1.", 7) != 0) {
		ret = -EAGAIN;
		goto out;
	}

	{
		const char *status = strchr(response, ' ');
		char *body = strstr(response, "\r\n\r\n");

		if (status == NULL || body == NULL) {
			ret = -EAGAIN;
			goto out;
		}
		body_off = body - response + 4;
		if (status[1] != '2') {
			ret = (status[1] == '4') ? -ENOENT : -EAGAIN;
			goto out;
		}
	}

	{
		char *line_end = strchr(response + body_off, '\n');

		if (line_end != NULL)
			*line_end = '\0';
		if (strlen(response + body_off) >= outlen) {
			ret = -ENAMETOOLONG;
			goto out;
		}
		strcpy(out, response + body_off);
		ret = 0;
	}

out:
	if (fd >= 0)
		close(fd);
	if (res != NULL)
		freeaddrinfo(res);
	return ret;
}

int swfs_resolver_lookup(const struct swfs_object_id *id, char *out,
			 size_t outlen)
{
	char hex[SWFS_OBJID_SIZE * 2 + 1];
	int ret;

	if (id == NULL || out == NULL || outlen < 2)
		return -EINVAL;

	/* The all zero id is reserved for the export root. */
	if (swfs_object_id_is_zero(id)) {
		out[0] = '\0';
		return 0;
	}

	ret = cache_get(id, out, outlen);
	if (ret == 0)
		return 0;

	swfs_object_id_format(id, hex, sizeof(hex));
	ret = http_fetch_path(hex, out, outlen);
	if (ret == 0) {
		swfs_resolver_remember(id, out);
		return 0;
	}

	return ret;
}
