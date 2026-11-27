/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * swfshttp_json.c - tiny JSON reader tailored to the SeaweedFS filer replies
 *
 * The filer returns a flat object of scalar fields (plus a few arrays that we
 * skip).  Rather than pulling in a full JSON library we use a small scanner
 * that walks strings with escape awareness and skips nested values.  All
 * numbers are parsed as unsigned 64 bit integers, which matters because the
 * filer Inode values do not fit in a double.
 */

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "swfshttp_int.h"

static const char *skip_ws(const char *p, const char *e)
{
	while (p < e && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
		p++;
	return p;
}

/* p points at the opening quote, return the position after the closing one */
static const char *scan_string(const char *p, const char *e)
{
	if (p >= e || *p != '"')
		return NULL;

	for (p++; p < e; p++) {
		if (*p == '\\') {
			p++;
			if (p >= e)
				return NULL;
		} else if (*p == '"') {
			return p + 1;
		}
	}
	return NULL;
}

static const char *scan_value(const char *p, const char *e)
{
	p = skip_ws(p, e);

	if (p >= e)
		return NULL;

	if (*p == '"')
		return scan_string(p, e);

	if (*p == '{' || *p == '[') {
		char open = *p;
		char close = (open == '{') ? '}' : ']';
		int depth = 0;

		for (; p < e; p++) {
			if (*p == '"') {
				p = scan_string(p, e);
				if (p == NULL)
					return NULL;
				p--;
			} else if (*p == open) {
				depth++;
			} else if (*p == close) {
				depth--;
				if (depth == 0)
					return p + 1;
			}
		}
		return NULL;
	}

	/* primitive: number, true, false, null */
	for (; p < e; p++) {
		if (*p == ',' || *p == '}' || *p == ']')
			return p;
	}
	return p;
}

int swfshttp_json_obj_foreach(const char *p, const char *e,
			      swfshttp_member_cb cb, void *arg)
{
	p = skip_ws(p, e);
	if (p >= e || *p != '{')
		return -EINVAL;
	p++;

	for (;;) {
		const char *kstart, *kend, *vstart, *vend;
		bool is_string;

		p = skip_ws(p, e);
		if (p >= e)
			return -EINVAL;
		if (*p == '}')
			return 0;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p != '"')
			return -EINVAL;

		kstart = p + 1;
		p = scan_string(p, e);
		if (p == NULL)
			return -EINVAL;
		kend = p - 1;

		p = skip_ws(p, e);
		if (p >= e || *p != ':')
			return -EINVAL;
		p = skip_ws(p + 1, e);

		vstart = p;
		is_string = (p < e && *p == '"');
		vend = scan_value(p, e);
		if (vend == NULL)
			return -EINVAL;

		if (is_string) {
			/* strip the quotes */
			if (cb(kstart, (size_t)(kend - kstart), vstart + 1,
			       (size_t)(vend - vstart - 2), true, arg))
				return 1;
		} else {
			const char *ve = vend;

			while (ve > vstart &&
			       (ve[-1] == ' ' || ve[-1] == '\t' ||
				ve[-1] == '\n' || ve[-1] == '\r'))
				ve--;
			if (cb(kstart, (size_t)(kend - kstart), vstart,
			       (size_t)(ve - vstart), false, arg))
				return 1;
		}

		p = vend;
	}
}

int swfshttp_json_arr_foreach(const char *p, const char *e,
			      swfshttp_member_cb cb, void *arg)
{
	p = skip_ws(p, e);
	if (p >= e || *p != '[')
		return -EINVAL;
	p++;

	for (;;) {
		const char *vstart, *vend;
		bool is_string;

		p = skip_ws(p, e);
		if (p >= e)
			return -EINVAL;
		if (*p == ']')
			return 0;
		if (*p == ',') {
			p++;
			continue;
		}

		vstart = p;
		is_string = (*p == '"');
		vend = scan_value(p, e);
		if (vend == NULL)
			return -EINVAL;

		if (is_string) {
			if (cb(NULL, 0, vstart + 1, (size_t)(vend - vstart - 2),
			       true, arg))
				return 1;
		} else {
			if (cb(NULL, 0, vstart, (size_t)(vend - vstart), false,
			       arg))
				return 1;
		}

		p = vend;
	}
}

bool swfshttp_json_find(const char *p, const char *e, const char *key,
			const char **val, size_t *vallen, bool *is_string)
{
	const char *found_val = NULL;
	size_t found_len = 0;
	bool found_str = false;

	p = skip_ws(p, e);
	if (p >= e || *p != '{')
		return false;
	p++;

	for (;;) {
		const char *kstart, *kend, *vstart, *vend;
		bool str;

		p = skip_ws(p, e);
		if (p >= e)
			break;
		if (*p == '}')
			break;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p != '"')
			break;

		kstart = p + 1;
		p = scan_string(p, e);
		if (p == NULL)
			break;
		kend = p - 1;

		p = skip_ws(p, e);
		if (p >= e || *p != ':')
			break;
		p = skip_ws(p + 1, e);

		vstart = p;
		str = (*p == '"');
		vend = scan_value(p, e);
		if (vend == NULL)
			break;

		if ((size_t)(kend - kstart) == strlen(key) &&
		    memcmp(kstart, key, strlen(key)) == 0) {
			if (str) {
				found_val = vstart + 1;
				found_len = (size_t)(vend - vstart - 2);
			} else {
				const char *ve = vend;

				while (ve > vstart && isspace((unsigned char)ve[-1]))
					ve--;
				found_val = vstart;
				found_len = (size_t)(ve - vstart);
			}
			found_str = str;
			break;
		}

		p = vend;
	}

	if (found_val == NULL)
		return false;

	if (val != NULL)
		*val = found_val;
	if (vallen != NULL)
		*vallen = found_len;
	if (is_string != NULL)
		*is_string = found_str;
	return true;
}

/* Decode a JSON string body (quotes already stripped) into out. */
static void json_unescape(const char *p, size_t len, char *out, size_t outlen)
{
	size_t i = 0, o = 0;

	while (i < len && o + 1 < outlen) {
		char c = p[i++];

		if (c != '\\') {
			out[o++] = c;
			continue;
		}
		if (i >= len)
			break;
		c = p[i++];
		switch (c) {
		case '"':
		case '\\':
		case '/':
			out[o++] = c;
			break;
		case 'b':
			out[o++] = '\b';
			break;
		case 'f':
			out[o++] = '\f';
			break;
		case 'n':
			out[o++] = '\n';
			break;
		case 'r':
			out[o++] = '\r';
			break;
		case 't':
			out[o++] = '\t';
			break;
		case 'u': {
			unsigned int cp = 0;
			int k;

			if (i + 4 > len)
				break;
			for (k = 0; k < 4; k++) {
				char h = p[i + k];

				cp <<= 4;
				if (h >= '0' && h <= '9')
					cp |= h - '0';
				else if (h >= 'a' && h <= 'f')
					cp |= h - 'a' + 10;
				else if (h >= 'A' && h <= 'F')
					cp |= h - 'A' + 10;
			}
			i += 4;

			if (cp < 0x80) {
				out[o++] = (char)cp;
			} else if (cp < 0x800) {
				if (o + 2 >= outlen)
					break;
				out[o++] = (char)(0xc0 | (cp >> 6));
				out[o++] = (char)(0x80 | (cp & 0x3f));
			} else {
				if (o + 3 >= outlen)
					break;
				out[o++] = (char)(0xe0 | (cp >> 12));
				out[o++] = (char)(0x80 | ((cp >> 6) & 0x3f));
				out[o++] = (char)(0x80 | (cp & 0x3f));
			}
			break;
		}
		default:
			out[o++] = c;
			break;
		}
	}
	out[o] = '\0';
}

/* Days since 1970-01-01 from a proleptic Gregorian date. */
static int64_t days_from_civil(int y, unsigned m, unsigned d)
{
	int64_t era, yoe, doy, doe;

	y -= m <= 2;
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = y - era * 400;
	doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
	doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	return era * 146097 + doe - 719468;
}

static bool parse_rfc3339(const char *s, size_t len, struct timespec *ts)
{
	char buf[64];
	int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
	int n;
	const char *p;
	long nsec = 0;
	int64_t secs;

	if (len >= sizeof(buf))
		return false;
	memcpy(buf, s, len);
	buf[len] = '\0';

	n = sscanf(buf, "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se);
	if (n != 6)
		return false;

	p = strchr(buf, 'T');
	if (p == NULL)
		return false;
	p = strchr(p, '.');
	if (p != NULL) {
		int digits = 0;

		p++;
		while (isdigit((unsigned char)*p) && digits < 9) {
			nsec = nsec * 10 + (*p - '0');
			digits++;
			p++;
		}
		while (digits < 9) {
			nsec *= 10;
			digits++;
		}
	}

	secs = days_from_civil(y, (unsigned)mo, (unsigned)d) * 86400 +
	       (int64_t)h * 3600 + (int64_t)mi * 60 + se;

	/* A trailing Z is expected; honour a numeric offset just in case. */
	p = strrchr(buf, 'Z');
	if (p == NULL) {
		char *end = buf + len;
		char *t = strrchr(buf, '+');

		if (t == NULL)
			t = strrchr(buf, '-');
		if (t != NULL && t > buf + 10) {
			int oh = 0, om = 0;

			if (sscanf(t + 1, "%2d:%2d", &oh, &om) == 2) {
				int64_t off = (int64_t)oh * 3600 + om * 60;

				if (*t == '+')
					secs -= off;
				else
					secs += off;
			}
			(void)end;
		}
	}

	ts->tv_sec = (time_t)secs;
	ts->tv_nsec = nsec;
	return true;
}

struct meta_ctx {
	struct swfshttp_meta *m;
};

static bool meta_member(const char *key, size_t keylen, const char *val,
			size_t vallen, bool is_string, void *arg)
{
	struct meta_ctx *ctx = arg;
	struct swfshttp_meta *m = ctx->m;

#define KEY_IS(k) (keylen == strlen(k) && memcmp(key, k, keylen) == 0)

	if (KEY_IS("FullPath") && is_string) {
		json_unescape(val, vallen, m->fullpath, sizeof(m->fullpath));
	} else if (KEY_IS("SymlinkTarget") && is_string) {
		json_unescape(val, vallen, m->symlink, sizeof(m->symlink));
	} else if (KEY_IS("Inode") && !is_string) {
		m->inode = strtoull(val, NULL, 10);
		m->has_inode = true;
	} else if (KEY_IS("FileSize") && !is_string) {
		m->size = strtoull(val, NULL, 10);
	} else if (KEY_IS("Mode") && !is_string) {
		m->mode = (uint32_t)strtoul(val, NULL, 10);
		m->has_mode = true;
	} else if (KEY_IS("Uid") && !is_string) {
		m->uid = (uint32_t)strtoul(val, NULL, 10);
	} else if (KEY_IS("Gid") && !is_string) {
		m->gid = (uint32_t)strtoul(val, NULL, 10);
	} else if ((KEY_IS("Mtime") || KEY_IS("Atime") || KEY_IS("Crtime")) &&
		   is_string) {
		struct timespec ts = { 0, 0 };

		if (vallen < 64 && parse_rfc3339(val, vallen, &ts)) {
			if (KEY_IS("Mtime"))
				m->mtime = ts;
			else if (KEY_IS("Atime"))
				m->atime = ts;
			else
				m->crtime = ts;
		}
	}
#undef KEY_IS
	return false;
}

int swfshttp_meta_parse(const char *json, size_t len, struct swfshttp_meta *m)
{
	struct meta_ctx ctx = { m };

	memset(m, 0, sizeof(*m));

	if (swfshttp_json_obj_foreach(json, json + len, meta_member, &ctx) < 0)
		return -EINVAL;

	if (!m->has_inode)
		return -EINVAL;

	return 0;
}
