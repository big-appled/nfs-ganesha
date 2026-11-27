/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfshttp_http.c - SeaweedFS filer HTTP client
 *
 * One libcurl easy handle is kept per thread and reused (curl_easy_reset)
 * so connections stay warm.  All calls are synchronous.
 */

#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "swfshttp_int.h"

static __thread CURL *t_curl;

int swfshttp_http_global_init(void)
{
	return curl_global_init(CURL_GLOBAL_DEFAULT);
}

void swfshttp_http_global_fini(void)
{
	curl_global_cleanup();
}

static CURL *get_curl(void)
{
	if (t_curl == NULL) {
		t_curl = curl_easy_init();
		return t_curl;
	}

	curl_easy_reset(t_curl);
	return t_curl;
}

/* ------------------------------------------------------------------ */
/* URL building                                                        */
/* ------------------------------------------------------------------ */

struct strbuf {
	char *p;
	size_t len;
	size_t cap;
};

static int sb_init(struct strbuf *b)
{
	b->cap = 256;
	b->len = 0;
	b->p = malloc(b->cap);
	if (b->p == NULL)
		return -ENOMEM;
	b->p[0] = '\0';
	return 0;
}

static int sb_grow(struct strbuf *b, size_t need)
{
	char *np;

	if (b->len + need + 1 <= b->cap)
		return 0;

	while (b->len + need + 1 > b->cap)
		b->cap *= 2;

	np = realloc(b->p, b->cap);
	if (np == NULL)
		return -ENOMEM;
	b->p = np;
	return 0;
}

static int sb_puts(struct strbuf *b, const char *s)
{
	size_t n = strlen(s);
	int rc;

	rc = sb_grow(b, n);
	if (rc != 0)
		return rc;
	memcpy(b->p + b->len, s, n + 1);
	b->len += n;
	return 0;
}

static int sb_putc(struct strbuf *b, char c)
{
	int rc = sb_grow(b, 1);

	if (rc != 0)
		return rc;
	b->p[b->len++] = c;
	b->p[b->len] = '\0';
	return 0;
}

static int sb_put_path(struct strbuf *b, const char *path)
{
	static const char hex[] = "0123456789ABCDEF";

	for (; *path != '\0'; path++) {
		unsigned char c = (unsigned char)*path;

		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
		    c == '~' || c == '/') {
			if (sb_putc(b, (char)c) != 0)
				return -ENOMEM;
		} else {
			if (sb_grow(b, 3) != 0)
				return -ENOMEM;
			b->p[b->len++] = '%';
			b->p[b->len++] = hex[c >> 4];
			b->p[b->len++] = hex[c & 0x0f];
			b->p[b->len] = '\0';
		}
	}
	return 0;
}

static char *build_url(const char *path, const char *query)
{
	struct strbuf b;
	size_t base = strlen(SWFSHTTP.filer_url);

	if (sb_init(&b) != 0)
		return NULL;

	sb_grow(&b, base + strlen(path) * 3 + 64);
	sb_puts(&b, SWFSHTTP.filer_url);
	if (b.len > 0 && b.p[b.len - 1] == '/')
		b.p[--b.len] = '\0';
	sb_put_path(&b, path);
	if (query != NULL) {
		sb_putc(&b, '?');
		sb_puts(&b, query);
	}
	return b.p;
}

/* ------------------------------------------------------------------ */
/* Request helpers                                                     */
/* ------------------------------------------------------------------ */

struct membuf {
	char *p;
	size_t len;
	size_t cap;
};

static size_t write_mem_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
	struct membuf *b = userdata;
	size_t n = size * nmemb;

	if (b->len + n + 1 > b->cap) {
		size_t cap = b->cap ? b->cap : 4096;
		char *np;

		while (b->len + n + 1 > cap)
			cap *= 2;
		np = realloc(b->p, cap);
		if (np == NULL)
			return 0;
		b->p = np;
		b->cap = cap;
	}
	memcpy(b->p + b->len, ptr, n);
	b->len += n;
	b->p[b->len] = '\0';
	return n;
}

struct rangebuf {
	char *p;
	size_t cap;
	size_t len;
};

static size_t write_range_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
	struct rangebuf *b = userdata;
	size_t n = size * nmemb;

	if (b->len + n > b->cap)
		n = b->cap - b->len;
	if (n > 0) {
		memcpy(b->p + b->len, ptr, n);
		b->len += n;
	}
	return size * nmemb;
}

struct fdbuf {
	int fd;
	uint64_t written;
};

static size_t write_fd_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
	struct fdbuf *b = userdata;
	size_t n = size * nmemb;
	size_t done = 0;

	while (done < n) {
		ssize_t w = write(b->fd, ptr + done, n - done);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		done += (size_t)w;
	}
	b->written += n;
	return n;
}

static int http_code_to_errno(long code)
{
	switch (code) {
	case 200:
	case 201:
	case 204:
	case 206:
		return 0;
	case 400:
		return -EINVAL;
	case 403:
		return -EACCES;
	case 404:
		return -ENOENT;
	case 409:
		return -EEXIST;
	case 416:
		return -ERANGE;
	default:
		return -EIO;
	}
}

static int curl_result(CURLcode rc, long code)
{
	if (rc == CURLE_OPERATION_TIMEDOUT)
		return -ETIMEDOUT;
	if (rc != CURLE_OK)
		return -EIO;
	return http_code_to_errno(code);
}

static void set_common(CURL *h, const char *url, long timeout)
{
	curl_easy_setopt(h, CURLOPT_URL, url);
	curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, 5L);
	curl_easy_setopt(h, CURLOPT_TIMEOUT, timeout);
	curl_easy_setopt(h, CURLOPT_TCP_KEEPALIVE, 1L);
	curl_easy_setopt(h, CURLOPT_ACCEPT_ENCODING, "");
}

/* ------------------------------------------------------------------ */
/* Public operations                                                   */
/* ------------------------------------------------------------------ */

int swfshttp_http_get_meta(const char *path, char **json, size_t *len)
{
	CURL *h = get_curl();
	struct membuf b = { 0 };
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	if (h == NULL)
		return -EIO;

	url = build_url(path, "metadata=true");
	if (url == NULL)
		return -ENOMEM;

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
	curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_mem_cb);
	curl_easy_setopt(h, CURLOPT_WRITEDATA, &b);

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	free(url);

	err = curl_result(rc, code);
	if (err != 0) {
		free(b.p);
		return err;
	}

	*json = b.p;
	*len = b.len;
	return 0;
}

int swfshttp_http_get_range(const char *path, uint64_t offset, size_t len,
			    void *buf, size_t *got, bool *eof)
{
	CURL *h = get_curl();
	struct rangebuf b = { buf, len, 0 };
	struct curl_slist *hdrs = NULL;
	char range[96];
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	if (h == NULL)
		return -EIO;

	url = build_url(path, NULL);
	if (url == NULL)
		return -ENOMEM;

	snprintf(range, sizeof(range), "Range: bytes=%llu-%llu",
		 (unsigned long long)offset,
		 (unsigned long long)(offset + len - 1));
	hdrs = curl_slist_append(NULL, range);

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
	curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_range_cb);
	curl_easy_setopt(h, CURLOPT_WRITEDATA, &b);

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	curl_slist_free_all(hdrs);
	free(url);

	if (rc == CURLE_OK && code == 416) {
		*got = 0;
		*eof = true;
		return 0;
	}

	err = curl_result(rc, code);
	if (err != 0)
		return err;

	*got = b.len;
	*eof = (b.len < len);
	return 0;
}

int swfshttp_http_get_to_fd(const char *path, int fd, uint64_t *size)
{
	CURL *h = get_curl();
	struct fdbuf b = { fd, 0 };
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	if (h == NULL)
		return -EIO;

	url = build_url(path, NULL);
	if (url == NULL)
		return -ENOMEM;

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
	curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_fd_cb);
	curl_easy_setopt(h, CURLOPT_WRITEDATA, &b);

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	free(url);

	err = curl_result(rc, code);
	if (err != 0)
		return err;

	*size = b.written;
	return 0;
}

struct upload_ctx {
	int fd;
	uint64_t left;
};

static size_t read_fd_cb(char *buf, size_t size, size_t nmemb, void *userdata)
{
	struct upload_ctx *u = userdata;
	size_t want = size * nmemb;
	size_t got = 0;

	if ((uint64_t)want > u->left)
		want = (size_t)u->left;
	while (got < want) {
		ssize_t r = read(u->fd, buf + got, want - got);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return CURL_READFUNC_ABORT;
		}
		if (r == 0)
			break;
		got += (size_t)r;
	}
	u->left -= got;
	return got;
}

int swfshttp_http_put_fd(const char *path, int fd, uint64_t len, uint32_t mode,
			 bool exists)
{
	CURL *h = get_curl();
	struct upload_ctx u = { fd, len };
	struct curl_slist *hdrs = NULL;
	char query[32];
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	(void)exists;

	if (h == NULL)
		return -EIO;

	snprintf(query, sizeof(query), "mode=%04o", mode & 07777);
	url = build_url(path, query);
	if (url == NULL)
		return -ENOMEM;

	/* Suppress "Expect: 100-continue"; the filer does not need it and it
	 * adds a round trip per file. */
	hdrs = curl_slist_append(NULL, "Expect:");
	hdrs = curl_slist_append(hdrs, "Content-Type: application/octet-stream");

	if (lseek(fd, 0, SEEK_SET) < 0) {
		free(url);
		curl_slist_free_all(hdrs);
		return -EIO;
	}

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
	curl_easy_setopt(h, CURLOPT_READFUNCTION, read_fd_cb);
	curl_easy_setopt(h, CURLOPT_READDATA, &u);
	curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE, (curl_off_t)len);
	curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	curl_slist_free_all(hdrs);
	free(url);

	err = curl_result(rc, code);
	return err;
}

int swfshttp_http_mkdir(const char *path)
{
	CURL *h = get_curl();
	struct curl_slist *hdrs = NULL;
	struct strbuf b;
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	if (h == NULL)
		return -EIO;

	if (sb_init(&b) != 0)
		return -ENOMEM;

	sb_puts(&b, SWFSHTTP.filer_url);
	if (b.len > 0 && b.p[b.len - 1] == '/')
		b.p[--b.len] = '\0';
	sb_put_path(&b, path);
	/* The filer only treats POST as mkdir when the path ends in '/'. */
	if (b.len == 0 || b.p[b.len - 1] != '/')
		sb_putc(&b, '/');
	url = b.p;

	hdrs = curl_slist_append(NULL, "Content-Type:");

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_POST, 1L);
	curl_easy_setopt(h, CURLOPT_POSTFIELDS, "");
	curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, 0L);
	curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	curl_slist_free_all(hdrs);
	free(url);

	err = curl_result(rc, code);
	return err;
}

int swfshttp_http_delete(const char *path, bool isdir)
{
	CURL *h = get_curl();
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	if (h == NULL)
		return -EIO;

	url = build_url(path, isdir ? "recursive=false" : NULL);
	if (url == NULL)
		return -ENOMEM;

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, "DELETE");

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	free(url);

	err = curl_result(rc, code);
	return err;
}

int swfshttp_http_rename(const char *oldpath, const char *newpath)
{
	CURL *h = get_curl();
	struct curl_slist *hdrs = NULL;
	struct strbuf q;
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	if (h == NULL)
		return -EIO;

	if (sb_init(&q) != 0)
		return -ENOMEM;
	sb_puts(&q, "mv.from=");
	sb_put_path(&q, oldpath);

	url = build_url(newpath, q.p);
	free(q.p);
	if (url == NULL)
		return -ENOMEM;

	hdrs = curl_slist_append(NULL, "Content-Type:");

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_POST, 1L);
	curl_easy_setopt(h, CURLOPT_POSTFIELDS, "");
	curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, 0L);
	curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	curl_slist_free_all(hdrs);
	free(url);

	err = curl_result(rc, code);
	return err;
}

int swfshttp_http_list(const char *dir, const char *lastname, size_t limit,
		       char **json, size_t *len)
{
	CURL *h = get_curl();
	struct membuf b = { 0 };
	struct curl_slist *hdrs = NULL;
	struct strbuf q;
	char *url;
	CURLcode rc;
	long code = 0;
	int err;

	if (h == NULL)
		return -EIO;

	if (sb_init(&q) != 0)
		return -ENOMEM;
	{
		char tmp[64];

		snprintf(tmp, sizeof(tmp), "limit=%zu", limit);
		sb_puts(&q, tmp);
	}
	if (lastname != NULL && lastname[0] != '\0') {
		sb_puts(&q, "&lastFileName=");
		sb_put_path(&q, lastname);
	}

	url = build_url(dir, q.p);
	free(q.p);
	if (url == NULL)
		return -ENOMEM;

	hdrs = curl_slist_append(NULL, "Accept: application/json");

	set_common(h, url, SWFSHTTP.io_timeout);
	curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
	curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_mem_cb);
	curl_easy_setopt(h, CURLOPT_WRITEDATA, &b);

	rc = curl_easy_perform(h);
	curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
	curl_slist_free_all(hdrs);
	free(url);

	err = curl_result(rc, code);
	if (err != 0) {
		free(b.p);
		return err;
	}

	*json = b.p;
	*len = b.len;
	return 0;
}
