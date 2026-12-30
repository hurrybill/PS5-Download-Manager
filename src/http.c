#include "http.h"
#include "log.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#if defined(__PROSPERO__) || defined(PSDM_TEST_TLS)
#define PSDM_VERIFIED_TLS
#include "certs_pem.h"
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#endif

#define MAX_HOPS    10
#define USER_AGENT  "PS5-Download-Manager"
/* Baidu file tickets can bind the range requests to the issuing agent. */
#define BAIDU_AGENT "netdisk"
#define HDR_MAX     (64 * 1024)

/* ---------------------------------------------------------------- parsing (both builds) */

int http_header(const char *headers, size_t len, const char *name, char *out, size_t n)
{
    size_t nlen = strlen(name), i = 0;
    if (n == 0) return 0;
    out[0] = 0;
    while (i < len) {
        size_t end = i;
        while (end < len && headers[end] != '\n') end++;
        if (end - i > nlen && strncasecmp(headers + i, name, nlen) == 0 && headers[i + nlen] == ':') {
            size_t v = i + nlen + 1, e = end;
            while (v < e && (headers[v] == ' ' || headers[v] == '\t')) v++;
            while (e > v && (headers[e - 1] == '\r' || headers[e - 1] == ' ' || headers[e - 1] == '\t')) e--;
            size_t k = e - v < n - 1 ? e - v : n - 1;
            memcpy(out, headers + v, k);
            out[k] = 0;
            return 1;
        }
        i = end + 1;
    }
    return 0;
}

int http_content_range(const char *value, long long *start, long long *end, long long *total)
{
    const char *p = value;
    char *q;
    *start = *end = *total = -1;
    while (*p == ' ') p++;
    if (strncasecmp(p, "bytes", 5) != 0) return 0;
    p += 5;
    while (*p == ' ') p++;
    if (*p == '*') {
        p++;
    } else {
        if (!isdigit((unsigned char)*p)) return 0;
        *start = strtoll(p, &q, 10);
        if (*q != '-' || !isdigit((unsigned char)q[1])) return 0;
        *end = strtoll(q + 1, &q, 10);
        p = q;
        if (*end < *start) return 0;
    }
    if (*p != '/') return 0;
    p++;
    if (*p == '*') return *start >= 0;
    if (!isdigit((unsigned char)*p)) return 0;
    *total = strtoll(p, &q, 10);
    return 1;
}

/* Length of "scheme://host[:port]", or 0 when url has no scheme */
static size_t origin_len(const char *url)
{
    const char *s = strstr(url, "://");
    if (!s || s == url) return 0;
    for (const char *c = url; c < s; c++)
        if (!isalpha((unsigned char)*c)) return 0;
    s += 3;
    return (size_t)(s - url) + strcspn(s, "/?#");
}

int http_url_resolve(const char *base, const char *location, char *out, size_t n)
{
    size_t olen = origin_len(base);
    int k;
    if (origin_len(location) > 0) {
        k = snprintf(out, n, "%s", location);
    } else if (olen == 0) {
        return 0;
    } else if (location[0] == '/' && location[1] == '/') {
        k = snprintf(out, n, "%.*s%s", (int)(strstr(base, "://") - base + 1), base, location);
    } else if (location[0] == '/') {
        k = snprintf(out, n, "%.*s%s", (int)olen, base, location);
    } else {
        size_t path_end = olen + strcspn(base + olen, "?#"), dir_end = olen;
        for (size_t i = olen; i < path_end; i++)
            if (base[i] == '/') dir_end = i + 1;
        if (dir_end == olen) k = snprintf(out, n, "%.*s/%s", (int)olen, base, location);
        else k = snprintf(out, n, "%.*s%s", (int)dir_end, base, location);
    }
    return k > 0 && (size_t)k < n;
}

void http_url_for_log(const char *url, char *out, size_t n)
{
    size_t k = strcspn(url, "?#");
    if (n) snprintf(out, n, "%.*s%s", (int)k, url, url[k] ? " (+query)" : "");
}

/* strcasestr, which is not in every libc */
static const char *find_ci(const char *s, const char *word)
{
    size_t n = strlen(word);
    for (; *s; s++)
        if (strncasecmp(s, word, n) == 0) return s;
    return NULL;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decodes in[0..len) into out */
static void pct_decode(const char *in, size_t len, char *out, size_t n)
{
    size_t o = 0;
    for (size_t i = 0; i < len && o + 1 < n; i++) {
        if (in[i] == '%' && i + 2 < len && hexval(in[i + 1]) >= 0 && hexval(in[i + 2]) >= 0) {
            out[o++] = (char)(hexval(in[i + 1]) * 16 + hexval(in[i + 2]));
            i += 2;
        } else {
            out[o++] = in[i];
        }
    }
    if (n) out[o] = 0;
}

static const char *const source_names[] = { "link", "baidu", "quark", "relay" };
static int plain_text(const char *s);

int http_source_parse(const char *name)
{
    if (!name[0]) return HTTP_WEB;
    for (size_t i = 0; i < sizeof(source_names) / sizeof(*source_names); ++i)
        if (!strcmp(name, source_names[i])) return (int)i;
    return -1;
}

const char *http_source_name(http_source_t source)
{
    return source_names[source];
}

static int host_in(const char *host, size_t n, const char *domain)
{
    size_t len = strlen(domain);
    return n >= len && (n == len || host[n - len - 1] == '.') && !strncasecmp(host + n - len, domain, len);
}

static int account_query(const char *url)
{
    const char *query = strchr(url, '?');
    while (query && *++query) {
        size_t len = strcspn(query, "=&");
        char key[32];
        pct_decode(query, len, key, sizeof(key));
        if (!strcasecmp(key, "access_token") || !strcasecmp(key, "refresh_token") ||
            !strcasecmp(key, "bduss") || !strcasecmp(key, "stoken")) return 1;
        query = strchr(query, '&');
    }
    return 0;
}

int http_cloud_opts(http_source_t source, const char *url, http_opts_t *out)
{
    if (!url || strlen(url) >= HTTP_URL_MAX || !plain_text(url) || strpbrk(url, " #\\") || account_query(url)) return 0;
    const char *host = url + 8;
    if (source == HTTP_CLOUD_RELAY) {
        /* File bridges are opt-in, scoped to a private IPv4 address and a file-specific ticket. */
        if (strncmp(url, "http://", 7)) return 0;
        host = url + 7;
        unsigned a, b, c, d, port;
        int path = 0;
        if (sscanf(host, "%3u.%3u.%3u.%3u:%5u%n", &a, &b, &c, &d, &port, &path) != 5 ||
            strspn(host, "0123456789.:") != (size_t)path ||
            a == 0 || b > 255 || c > 255 || d > 255 || port == 0 || port > 65535 ||
            !(a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)) ||
            strncmp(host + path, "/file?ticket=", 13) ||
            strlen(host + path + 13) != 64 || strspn(host + path + 13, "0123456789abcdef") != 64) return 0;
    } else {
        if (strncmp(url, "https://", 8)) return 0;
        size_t n = strcspn(host, "/?");
        if (!n || strspn(host, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") != n ||
            host[n] != '/' || !host[n + 1] || host[n + 1] == '?') return 0;
        const char *path = host + n;
        if (source == HTTP_BAIDU) {
            if ((!host_in(host, n, "baidu.com") && !host_in(host, n, "baidupcs.com")) ||
                (n == sizeof("pan.baidu.com") - 1 && host_in(host, n, "pan.baidu.com") &&
                 strncmp(path, "/rest/", 6))) return 0;
        } else if (source == HTTP_QUARK) {
            if (!host_in(host, n, "quark.cn")) return 0;
            if (n == sizeof("pan.quark.cn") - 1 && host_in(host, n, "pan.quark.cn")) {
                size_t top = strcspn(path + 1, "/?");
                if ((top == 1 && !strncasecmp(path + 1, "s", top)) ||
                    (top == 4 && !strncasecmp(path + 1, "list", top)) ||
                    (top == 5 && !strncasecmp(path + 1, "drive", top))) return 0;
            }
        } else return 0;
    }
    if (out) {
        memset(out, 0, sizeof(*out));
        out->source = source;
        if (source == HTTP_BAIDU) snprintf(out->agent, sizeof(out->agent), BAIDU_AGENT);
        if (source == HTTP_QUARK) snprintf(out->referer, sizeof(out->referer), "https://pan.quark.cn/");
    }
    return 1;
}

int http_disposition_name(const char *value, char *out, size_t n)
{
    const char *p;
    out[0] = 0;
    /* filename*=UTF-8''name%20here */
    for (p = value; (p = find_ci(p, "filename*=")) != NULL; p++) {
        const char *v = p + 10, *q = strstr(v, "''");
        if (!q) break;
        q += 2;
        size_t len = strcspn(q, "; \t");
        pct_decode(q, len, out, n);
        if (out[0]) return 1;
    }
    for (p = value; (p = find_ci(p, "filename=")) != NULL; p++) {
        if (p > value && p[-1] == '*') continue;
        const char *v = p + 9;
        size_t o = 0;
        if (*v == '"') {
            for (v++; *v && *v != '"' && o + 1 < n; v++) {
                if (*v == '\\' && v[1]) v++;
                out[o++] = *v;
            }
        } else {
            size_t len = strcspn(v, "; \t");
            for (size_t i = 0; i < len && o + 1 < n; i++) out[o++] = v[i];
        }
        out[o] = 0;
        if (out[0]) return 1;
    }
    return 0;
}

int http_url_name(const char *url, char *out, size_t n)
{
    size_t o = origin_len(url);
    size_t end = o + strcspn(url + o, "?#"), start = end;
    while (start > o && url[start - 1] != '/') start--;
    pct_decode(url + start, end - start, out, n);
    return out[0] != 0;
}

/* The scheme, host and port of a URL, for errors and logs */
static void url_host(const char *url, char *out, size_t n)
{
    const char *s = strstr(url, "://");
    s = s ? s + 3 : url;
    snprintf(out, n, "%.*s", (int)strcspn(s, "/?#"), s);
}

int http_same_site(const char *a, const char *b)
{
    size_t la = origin_len(a), lb = origin_len(b);
    const char *ha = strstr(a, "://"), *hb = strstr(b, "://");
    if (!la || !lb) return 0;
    if (!strncasecmp(a, "https:", 6) && strncasecmp(b, "https:", 6)) return 0;
    la -= (size_t)(ha + 3 - a);
    lb -= (size_t)(hb + 3 - b);
    return la > 0 && la == lb && !strncasecmp(ha + 3, hb + 3, la);
}

static int plain_text(const char *s)
{
    for (; *s; s++)
        if ((unsigned char)*s < ' ' || *s == 127) return 0;
    return 1;
}

int http_opts_ok(const http_opts_t *o)
{
    return plain_text(o->cookie) && plain_text(o->auth) && plain_text(o->referer) && plain_text(o->agent);
}

/* The headers of one request */
typedef struct {
    const char *agent, *cookie, *auth;   /* the last two NULL when not sent */
    char referer[1024];                  /* "" when not sent */
    const char *method;                  /* NULL for GET */
    const char *type, *body;             /* Content-Type and body, NULL for none */
    size_t body_len;
} sent_t;

/* What of opts goes to url: a redirect to another host gets no cookie and no login, and only the
 * site of the referring page, as in a browser */
static void pick_headers(const http_opts_t *opts, const char *site, const char *url, sent_t *h)
{
    memset(h, 0, sizeof(*h));
    h->agent = USER_AGENT;
    if (!opts) return;
    int own = site && http_same_site(site, url);
    if (opts->agent[0]) h->agent = opts->agent;
    if (own && opts->cookie[0]) h->cookie = opts->cookie;
    if (own && opts->auth[0]) h->auth = opts->auth;
    if (!opts->referer[0]) return;
    if (own) snprintf(h->referer, sizeof(h->referer), "%s", opts->referer);
    else if (origin_len(opts->referer)) snprintf(h->referer, sizeof(h->referer), "%.*s/", (int)origin_len(opts->referer), opts->referer);
}

int http_looks_like_page(const char *body, size_t len)
{
    size_t i = len >= 3 && !memcmp(body, "\xef\xbb\xbf", 3) ? 3 : 0;
    while (i < len && isspace((unsigned char)body[i])) i++;
    return (len - i >= 14 && !strncasecmp(body + i, "<!doctype html", 14)) || (len - i >= 5 && !strncasecmp(body + i, "<html", 5));
}

static int is_html_name(const char *name)
{
    const char *dot = strrchr(name, '.');
    return dot && (!strcasecmp(dot, ".html") || !strcasecmp(dot, ".htm"));
}

/* A web page: HTML, unless it is sent as a file with another kind of name (some download scripts
 * forget to say the type and their server fills in HTML) */
static void read_kind(const char *hdrs, size_t len, http_info_t *info)
{
    char type[128], v[512], name[256] = "";
    info->typed = http_header(hdrs, len, "Content-Type", type, sizeof(type)) && type[0];
    if (!info->typed || (strncasecmp(type, "text/html", 9) && strncasecmp(type, "application/xhtml", 17))) return;
    if (http_header(hdrs, len, "Content-Disposition", v, sizeof(v))) http_disposition_name(v, name, sizeof(name));
    info->page = !name[0] || is_html_name(name);
}

/* Fills info from a 2xx response's headers */
static void read_info(const char *hdrs, size_t len, http_info_t *info)
{
    char v[512];
    if (http_header(hdrs, len, "Content-Length", v, sizeof(v))) info->length = strtoll(v, NULL, 10);
    if (http_header(hdrs, len, "Content-Range", v, sizeof(v))) {
        long long s, e, t;
        if (http_content_range(v, &s, &e, &t)) {
            info->range_start = s;
            info->range_end = e;
            info->range_total = t;
        }
    }
    read_kind(hdrs, len, info);
    http_header(hdrs, len, "ETag", info->etag, sizeof(info->etag));
    http_header(hdrs, len, "Last-Modified", info->last_modified, sizeof(info->last_modified));
    if (http_header(hdrs, len, "Content-Disposition", v, sizeof(v)))
        http_disposition_name(v, info->filename, sizeof(info->filename));
}

#define REUSE_SESS_FAILS   3
#define REUSE_GLOBAL_FAILS 16

static long long g_reuse_ok, g_reuse_fresh, g_reuse_fallbacks;
static int g_reuse_fails, g_reuse_disabled;

static void url_origin(const char *url, char *out, size_t n)
{
    const char *p = strstr(url, "://");
    if (!p) {
        out[0] = 0;
        return;
    }
    p += 3;
    size_t len = (size_t)(p - url) + strcspn(p, "/?#");
    if (len >= n) len = n - 1;
    memcpy(out, url, len);
    out[len] = 0;
}

static int header_says_close(const char *hdrs, size_t len)
{
    char v[128];
    if (!http_header(hdrs, len, "Connection", v, sizeof(v))) return 0;
    for (char *p = v; *p; p++) {
        if (!strncasecmp(p, "close", 5) && (p == v || p[-1] == ' ' || p[-1] == ',' || p[-1] == '\t') &&
            (p[5] == 0 || p[5] == ' ' || p[5] == ',' || p[5] == '\t'))
            return 1;
    }
    return 0;
}

static void reuse_record_fallback(int *sess_fails, int *sess_no_reuse, const char *err)
{
    int sf = ++(*sess_fails);
    int gf = __atomic_add_fetch(&g_reuse_fails, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_reuse_fallbacks, 1, __ATOMIC_RELAXED);
    if (gf <= 5) log_line("http: keep-alive reuse failed (%s), fresh retry succeeded (fallback %d)", err, gf);
    if (sf >= REUSE_SESS_FAILS) *sess_no_reuse = 1;
    if (gf >= REUSE_GLOBAL_FAILS && !__atomic_exchange_n(&g_reuse_disabled, 1, __ATOMIC_RELAXED))
        log_line("http: keep-alive reuse disabled after %d fallbacks; using fresh connections", gf);
}

/* ---------------------------------------------------------------- PS5: libSceHttp */

struct http_sess {
    int fd;
    char origin[288];
    int reuse_fails, no_reuse;
#ifdef __PROSPERO__
    int tmpl, conn;
    int insecure, has_cookie;
    char agent[256];
#endif
};

struct http_conn {
    http_sess_t *sess;
    int reused;
    volatile int aborted;
    int status;
    const char *hdrs;
    size_t hdr_len;
    int fd;
    char *buf;
    size_t body_off, body_len;
    long long remaining;
    long long chunk_left;
    int chunked, chunk_end;
#ifdef PSDM_VERIFIED_TLS
    mbedtls_ssl_context *tls;
#endif
#ifdef __PROSPERO__
    int tmpl, conn, req;
#endif
};

static void sess_close_conn(http_sess_t *s);
static void conn_free(http_conn_t *c, int keep);

#ifdef PSDM_VERIFIED_TLS
static mbedtls_x509_crt trusted_roots;
static mbedtls_ssl_config tls_config;
static int root_count = -1;

static int tls_random(void *unused, unsigned char *out, size_t count)
{
    (void)unused;
    arc4random_buf(out, count);
    return 0;
}

static int init_verified_tls(void)
{
    mbedtls_x509_crt_init(&trusted_roots);
    mbedtls_ssl_config_init(&tls_config);
    int r = mbedtls_x509_crt_parse(&trusted_roots, (const unsigned char *)CERTS_PEM, CERTS_PEM_LEN + 1);
    if (r < 0 || !trusted_roots.raw.p) {
        log_line("http: Mozilla CA bundle unavailable to Mbed TLS (%d)", r);
        return 0;
    }
    r = mbedtls_ssl_config_defaults(&tls_config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT);
    if (r < 0) {
        log_line("http: verified TLS configuration failed (%d)", r);
        return 0;
    }
    mbedtls_ssl_conf_authmode(&tls_config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&tls_config, &trusted_roots, NULL);
    mbedtls_ssl_conf_rng(&tls_config, tls_random, NULL);
    root_count = 0;
    for (const mbedtls_x509_crt *p = &trusted_roots; p && p->raw.p; p = p->next) root_count++;
    log_line("http: %d Mozilla roots ready for verified HTTPS", root_count);
    return 1;
}
#endif

#ifdef __PROSPERO__

int sceNetInit(void);
int sceNetPoolCreate(const char *name, int size, int flags);
int sceSslInit(size_t pool_size);
int sceHttpInit(int net_pool, int ssl_ctx, size_t pool_size);
int sceHttpCreateTemplate(int http_ctx, const char *user_agent, int http_ver, int auto_proxy);
int sceHttpDeleteTemplate(int tmpl);
int sceHttpCreateConnectionWithURL(int tmpl, const char *url, int keepalive);
int sceHttpDeleteConnection(int conn);
int sceHttpCreateRequestWithURL2(int conn, const char *method, const char *url, uint64_t content_length);
int sceHttpDeleteRequest(int req);
int sceHttpSetCookieEnabled(int id, int enable);
int sceHttpAbortRequest(int req);
int sceHttpAddRequestHeader(int id, const char *name, const char *value, uint32_t mode);
int sceHttpSendRequest(int req, const void *data, size_t size);
int sceHttpGetStatusCode(int req, int *status);
int sceHttpGetAllResponseHeaders(int req, char **headers, size_t *size);
int sceHttpReadData(int req, void *data, size_t size);
int sceHttpSetAutoRedirect(int id, int enable);
int sceHttpSetConnectTimeOut(int id, uint32_t usec);
int sceHttpSetRecvTimeOut(int id, uint32_t usec);
int sceHttpSetSendTimeOut(int id, uint32_t usec);
int sceHttpSetResolveTimeOut(int id, uint32_t usec);
int sceHttpSetResponseHeaderMaxSize(int id, size_t size);
int sceHttpsGetSslError(int req, int *err, uint32_t *detail);
typedef int (*https_cb_t)(int ssl_ctx, unsigned int verify_err, void *const certs[], int cert_num, void *arg);
int sceHttpsSetSslCallback(int id, https_cb_t cb, void *arg);
/* Three size_t and an int in the PS4 SDK; padded in case the PS5 struct grew */
typedef struct {
    size_t pool_size, max_inuse, cur_inuse;
    int32_t reserved;
    char pad[64];
} pool_stats_t;
int sceHttpGetMemoryPoolStats(int http_ctx, pool_stats_t *st);
int sceSslGetMemoryPoolStats(int ssl_ctx, pool_stats_t *st);

/* Never sceHttpsDisableOption: on the console it does not return and takes the process with it
 * (PS5 13.60, spike, 1 Dec). Skipping verification is an SSL callback that accepts. */

#define HTTP_VER_1_1      2
#define HEADER_OVERWRITE  0
#define NET_POOL   (256 * 1024)
/* The SSL pool used about 75 KB per connection (16 connections: 1.2 MB, PS5, 1 Dec); 64 need about 5 MB */
#define SSL_POOL   (16 * 1024 * 1024)
#define HTTP_POOL  (8 * 1024 * 1024)


static int g_http_ctx = -1;
static int g_ssl_ctx = -1;

/* The receive buffer each connection asks for. The PS5 gives 64 KB, which held a connection near
 * 1 MB/s from a far server (PS5 13.60, 1 Dec), and grants at most 512 KB (ps5-patchdl
 * issue 17, 13.60, Oct). */
#define RCVBUF_WANT  (512 * 1024)

static int g_rcvbuf_logs;
static pthread_mutex_t g_scan_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_scan_epoch;

/* libSceHttp opens its sockets itself and how to reach them before connect is not known, so the
 * connected TCP sockets of this process get the larger buffer right after the request is sent.
 * Only the receive buffer of our own sockets is touched, and only upwards. */
static void raise_rcvbuf(void)
{
    /* Requests already sent before another scan starts share its result.
     * A socket connected during a scan still gets a subsequent full pass. */
    unsigned epoch = __atomic_load_n(&g_scan_epoch, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&g_scan_lock);
    if (epoch != __atomic_load_n(&g_scan_epoch, __ATOMIC_RELAXED)) {
        pthread_mutex_unlock(&g_scan_lock);
        return;
    }
    __atomic_add_fetch(&g_scan_epoch, 1, __ATOMIC_RELEASE);
    int found = 0, raised = 0, before = 0, after = 0;
    for (int fd = 3; fd < 1024; fd++) {
        int type = 0, cur = 0;
        socklen_t len = sizeof(type);
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0 || type != SOCK_STREAM) continue;
        if (getpeername(fd, (struct sockaddr *)&peer, &plen) != 0) continue;
        found++;
        len = sizeof(cur);
        if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cur, &len) != 0 || cur >= RCVBUF_WANT) continue;
        int want = RCVBUF_WANT;
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &want, sizeof(want));
        int now = 0;
        len = sizeof(now);
        getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &now, &len);
        if (now > cur) raised++;
        before = cur;
        after = now;
    }
    int report = g_rcvbuf_logs < 4;
    if (report) g_rcvbuf_logs++;
    pthread_mutex_unlock(&g_scan_lock);
    if (report) {
        log_line("http: receive buffers: %d connected socket(s), %d raised (last %d KB -> %d KB)", found, raised,
                 before / 1024, after / 1024);
    }
}

static int accept_any(int ssl_ctx, unsigned int verify_err, void *const certs[], int cert_num, void *arg)
{
    (void)ssl_ctx;
    (void)verify_err;
    (void)certs;
    (void)cert_num;
    (void)arg;
    return 0;
}

int http_init(void)
{
    int r = sceNetInit();
    if (r < 0) log_line("http: sceNetInit 0x%08x", (unsigned)r);
    int net = sceNetPoolCreate("ps5dm", NET_POOL, 0);
    if (net < 0) {
        log_line("http: sceNetPoolCreate failed 0x%08x", (unsigned)net);
        return 0;
    }
    g_ssl_ctx = sceSslInit(SSL_POOL);
    if (g_ssl_ctx < 0) {
        log_line("http: sceSslInit(%d MB) failed 0x%08x, trying 4 MB", SSL_POOL >> 20, (unsigned)g_ssl_ctx);
        g_ssl_ctx = sceSslInit(4 * 1024 * 1024);
    }
    if (g_ssl_ctx < 0) {
        log_line("http: sceSslInit failed 0x%08x", (unsigned)g_ssl_ctx);
        return 0;
    }
    g_http_ctx = sceHttpInit(net, g_ssl_ctx, HTTP_POOL);
    if (g_http_ctx < 0) {
        log_line("http: sceHttpInit failed 0x%08x", (unsigned)g_http_ctx);
        return 0;
    }
    log_line("http: native HTTP library ready (context %d)", g_http_ctx);
    init_verified_tls();
    return 1;
}

void http_log_pools(void)
{
    pool_stats_t h, s;
    memset(&h, 0, sizeof(h));
    memset(&s, 0, sizeof(s));
    sceHttpGetMemoryPoolStats(g_http_ctx, &h);
    sceSslGetMemoryPoolStats(g_ssl_ctx, &s);
    log_line("http: pools used at most: http %zu of %zu KB, ssl %zu of %zu KB", h.max_inuse / 1024, h.pool_size / 1024,
             s.max_inuse / 1024, s.pool_size / 1024);
    log_line("http: connections: %lld reused, %lld fresh, %lld fallback(s)%s",
             __atomic_load_n(&g_reuse_ok, __ATOMIC_RELAXED),
             __atomic_load_n(&g_reuse_fresh, __ATOMIC_RELAXED),
             __atomic_load_n(&g_reuse_fallbacks, __ATOMIC_RELAXED),
             __atomic_load_n(&g_reuse_disabled, __ATOMIC_RELAXED) ? " (reuse disabled)" : "");
}

/* One request, no redirects. NULL when there was no answer (info->error says why). */
static http_conn_t *native_open(http_sess_t *s, const char *url, const char *range, int insecure, const sent_t *h, http_info_t *info)
{
    char host[256], origin[288];
    int use_sess = s && !s->no_reuse && !__atomic_load_n(&g_reuse_disabled, __ATOMIC_RELAXED) && !h->method;
    url_host(url, host, sizeof(host));
    url_origin(url, origin, sizeof(origin));

    for (int attempt = 0; attempt < 2; attempt++) {
        http_conn_t *c = calloc(1, sizeof(*c));
        int r, reused = 0;
        if (!c) {
            snprintf(info->error, sizeof(info->error), "out of memory");
            return NULL;
        }
        c->sess = use_sess ? s : NULL;
        c->fd = -1;
        c->tmpl = c->conn = c->req = -1;
        if (use_sess && s->conn >= 0) {
            int same = !strcmp(s->origin, origin) && s->insecure == insecure && s->has_cookie == (h->cookie != NULL) &&
                       !strcmp(s->agent, h->agent);
            if (same) {
                c->tmpl = s->tmpl;
                c->conn = s->conn;
                reused = 1;
            } else {
                sess_close_conn(s);
            }
        }
        if (!reused) {
            int tmpl = sceHttpCreateTemplate(g_http_ctx, h->agent, HTTP_VER_1_1, 0);
            if (tmpl < 0) {
                snprintf(info->error, sizeof(info->error), "the HTTP library refused a new request (0x%08x)", (unsigned)tmpl);
                free(c);
                return NULL;
            }
            sceHttpSetResolveTimeOut(tmpl, 15 * 1000000);
            sceHttpSetConnectTimeOut(tmpl, 20 * 1000000);
            sceHttpSetSendTimeOut(tmpl, 20 * 1000000);
            sceHttpSetRecvTimeOut(tmpl, 30 * 1000000);
            sceHttpSetAutoRedirect(tmpl, 0);
            /* GitHub's answers were "header too large" (0x80431073) with the default (PS5, spike, 1 Dec) */
            sceHttpSetResponseHeaderMaxSize(tmpl, HDR_MAX);
            if (h->cookie) sceHttpSetCookieEnabled(tmpl, 0);  /* the given cookie, not the library's own */
            if (insecure) sceHttpsSetSslCallback(tmpl, accept_any, NULL);
            int conn = sceHttpCreateConnectionWithURL(tmpl, url, 1);
            if (conn < 0) {
                snprintf(info->error, sizeof(info->error), "bad URL or no connection slot (0x%08x)", (unsigned)conn);
                sceHttpDeleteTemplate(tmpl);
                free(c);
                return NULL;
            }
            c->tmpl = tmpl;
            c->conn = conn;
            if (use_sess) {
                s->tmpl = tmpl;
                s->conn = conn;
                s->insecure = insecure;
                s->has_cookie = h->cookie != NULL;
                snprintf(s->origin, sizeof(s->origin), "%s", origin);
                snprintf(s->agent, sizeof(s->agent), "%s", h->agent);
            }
        }
        c->reused = reused;
        c->req = sceHttpCreateRequestWithURL2(c->conn, h->method ? h->method : "GET", url, h->body ? h->body_len : 0);
        if (c->req < 0) {
            snprintf(info->error, sizeof(info->error), "the HTTP library refused the request (0x%08x)", (unsigned)c->req);
            conn_free(c, 0);
            if (reused && attempt == 0) continue;
            return NULL;
        }
        if (range) sceHttpAddRequestHeader(c->req, "Range", range, HEADER_OVERWRITE);
        if (h->cookie) sceHttpAddRequestHeader(c->req, "Cookie", h->cookie, HEADER_OVERWRITE);
        if (h->auth) sceHttpAddRequestHeader(c->req, "Authorization", h->auth, HEADER_OVERWRITE);
        if (h->referer[0]) sceHttpAddRequestHeader(c->req, "Referer", h->referer, HEADER_OVERWRITE);
        if (h->type) sceHttpAddRequestHeader(c->req, "Content-Type", h->type, HEADER_OVERWRITE);
        r = sceHttpSendRequest(c->req, h->body, h->body ? h->body_len : 0);
        if (r < 0) {
            int ssl_err = 0;
            uint32_t detail = 0;
            int aborted = c->aborted;
            if (sceHttpsGetSslError(c->req, &ssl_err, &detail) == 0 && (ssl_err || detail)) {
                info->cert_error = (detail & 0x3E) != 0;
                snprintf(info->error, sizeof(info->error), "%s: %s (ssl 0x%08x, detail 0x%x)", host,
                         info->cert_error ? "certificate not trusted" : "secure connection failed", (unsigned)ssl_err,
                         (unsigned)detail);
            } else {
                snprintf(info->error, sizeof(info->error), "%s: no answer (0x%08x)", host, (unsigned)r);
            }
            conn_free(c, 0);
            if (reused && attempt == 0 && !aborted) continue;
            return NULL;
        }
        if (!reused) raise_rcvbuf();
        r = sceHttpGetStatusCode(c->req, &c->status);
        if (r < 0) {
            int aborted = c->aborted;
            snprintf(info->error, sizeof(info->error), "%s: bad answer (0x%08x)", host, (unsigned)r);
            conn_free(c, 0);
            if (reused && attempt == 0 && !aborted) continue;
            return NULL;
        }
        char *got = NULL;
        size_t got_len = 0;
        if (sceHttpGetAllResponseHeaders(c->req, &got, &got_len) == 0 && got) {
            c->hdrs = got;
            c->hdr_len = got_len;
        } else {
            c->hdrs = "";
            c->hdr_len = 0;
        }
        if (reused) __atomic_add_fetch(&g_reuse_ok, 1, __ATOMIC_RELAXED);
        else __atomic_add_fetch(&g_reuse_fresh, 1, __ATOMIC_RELAXED);
        if (attempt == 1 && use_sess) reuse_record_fallback(&s->reuse_fails, &s->no_reuse, info->error);
        return c;
    }
    return NULL;
}

#else
int http_init(void)
{
#ifdef PSDM_VERIFIED_TLS
    return init_verified_tls();
#else
    return 1;
#endif
}

void http_log_pools(void)
{
    log_line("http: connections: %lld reused, %lld fresh, %lld fallback(s)%s",
             __atomic_load_n(&g_reuse_ok, __ATOMIC_RELAXED),
             __atomic_load_n(&g_reuse_fresh, __ATOMIC_RELAXED),
             __atomic_load_n(&g_reuse_fallbacks, __ATOMIC_RELAXED),
             __atomic_load_n(&g_reuse_disabled, __ATOMIC_RELAXED) ? " (reuse disabled)" : "");
}
#endif

int http_roots_loaded(void)
{
#ifdef PSDM_VERIFIED_TLS
    return root_count;
#else
    return 0;
#endif
}

static void sess_close_conn(http_sess_t *s)
{
#ifdef __PROSPERO__
    if (s->conn >= 0) {
        sceHttpDeleteConnection(s->conn);
        s->conn = -1;
    }
    if (s->tmpl >= 0) {
        sceHttpDeleteTemplate(s->tmpl);
        s->tmpl = -1;
    }
#endif
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->origin[0] = 0;
}

http_sess_t *http_sess_new(void)
{
    http_sess_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->fd = -1;
#ifdef __PROSPERO__
    s->tmpl = s->conn = -1;
#endif
    return s;
}

void http_sess_free(http_sess_t *s)
{
    if (!s) return;
    sess_close_conn(s);
    free(s);
}

static void conn_free(http_conn_t *c, int keep)
{
#ifdef __PROSPERO__
    if (c->fd < 0) {
        if (c->req >= 0) sceHttpDeleteRequest(c->req);
        if (c->sess) {
            if (!keep) sess_close_conn(c->sess);
        } else {
            if (c->conn >= 0) sceHttpDeleteConnection(c->conn);
            if (c->tmpl >= 0) sceHttpDeleteTemplate(c->tmpl);
        }
        free(c);
        return;
    }
#endif
#ifdef PSDM_VERIFIED_TLS
    if (c->tls) {
        mbedtls_ssl_free(c->tls);
        free(c->tls);
        keep = 0;
    }
#endif
    if (c->sess) {
        if (keep) c->sess->fd = c->fd;
        else {
            if (c->fd >= 0) close(c->fd);
            c->sess->fd = -1;
            c->sess->origin[0] = 0;
        }
    } else if (c->fd >= 0) {
        close(c->fd);
    }
    free(c->buf);
    free(c);
}

#define REQ_MAX  (HTTP_URL_MAX + sizeof(http_opts_t) + 512)

static ssize_t socket_recv(int fd, void *data, size_t n)
{
    ssize_t r;
    do { r = recv(fd, data, n, 0); } while (r < 0 && errno == EINTR);
    return r;
}

static ssize_t socket_send(int fd, const void *data, size_t n)
{
    ssize_t r;
    do { r = send(fd, data, n, 0); } while (r < 0 && errno == EINTR);
    return r;
}

#ifdef PSDM_BAIDU_ROUTER_DNS
static unsigned dns_number(const unsigned char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

static size_t dns_name_end(const unsigned char *message, size_t size, size_t at)
{
    while (at < size) {
        unsigned k = message[at++];
        if (!k) return at;
        if ((k & 0xc0) == 0xc0)
            return at < size && (((k & 0x3f) << 8) | message[at]) < size ? at + 1 : 0;
        if (k > 63 || k > size - at) break;
        at += k;
    }
    return 0;
}

static int public_dns_address(const unsigned char *ip)
{
    unsigned a = ip[0], b = ip[1];
    return a && a < 224 && a != 10 && a != 127 && !(a == 100 && b >= 64 && b <= 127) &&
           !(a == 169 && b == 254) && !(a == 172 && b >= 16 && b <= 31) &&
           !(a == 192 && (b == 0 || b == 168)) && !(a == 198 && (b == 18 || b == 19));
}

/* Ask the configured local router only when the normal resolver returns a known
 * fake IP for Baidu login. TLS still verifies the original hostname. */
static int baidu_router_address(const char *host, struct sockaddr_in *peer)
{
    unsigned char query[64] = { 0, 0, 1, 0, 0, 1 };
    size_t request_size = 12;
    for (const char *label = host; *label;) {
        size_t len = strcspn(label, ".");
        if (!len || len > 63 || len + request_size + 6 > sizeof(query)) return 0;
        query[request_size++] = (unsigned char)len;
        memcpy(query + request_size, label, len);
        request_size += len;
        label += len + (label[len] == '.');
    }
    query[request_size + 2] = 1;
    query[request_size + 4] = 1;
    request_size += 5;
    arc4random_buf(query, 2);
    struct sockaddr_in router = { .sin_family = AF_INET, .sin_port = htons(53) };
    if (inet_pton(AF_INET, PSDM_BAIDU_ROUTER_DNS, &router.sin_addr) != 1) return 0;
    const unsigned char *router_ip = (const unsigned char *)&router.sin_addr;
    if (!(router_ip[0] == 10 || (router_ip[0] == 172 && router_ip[1] >= 16 && router_ip[1] <= 31) ||
          (router_ip[0] == 192 && router_ip[1] == 168))) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct timeval timeout = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    unsigned char message[512];
    ssize_t n = -1;
    if (connect(fd, (const struct sockaddr *)&router, sizeof(router)) == 0 &&
        send(fd, query, request_size, 0) == (ssize_t)request_size) n = recv(fd, message, sizeof(message), 0);
    close(fd);
    if (n < (ssize_t)request_size || memcmp(query, message, 2) || (message[2] & 0xfa) != 0x80 ||
        (message[3] & 15) || dns_number(message + 4) != 1 ||
        memcmp(query + 12, message + 12, request_size - 12)) return 0;
    size_t at = request_size, size = (size_t)n;
    for (unsigned i = 0; i < dns_number(message + 6); ++i) {
        at = dns_name_end(message, size, at);
        if (!at || size - at < 10) break;
        unsigned type = dns_number(message + at), klass = dns_number(message + at + 2);
        unsigned length = dns_number(message + at + 8);
        at += 10;
        if (length > size - at) break;
        if (type == 1 && klass == 1 && length == 4 && public_dns_address(message + at)) {
            memcpy(&peer->sin_addr, message + at, 4);
            return 1;
        }
        at += length;
    }
    return 0;
}

static void baidu_check_fake_ip(const char *host, struct addrinfo *addresses)
{
    if ((strcmp(host, "passport.baidu.com") && strcmp(host, "openapi.baidu.com") &&
         strcmp(host, "pan.baidu.com") && strcmp(host, "d.pcs.baidu.com")) ||
        !addresses || addresses->ai_family != AF_INET) return;
    struct sockaddr_in *peer = (struct sockaddr_in *)addresses->ai_addr;
    const unsigned char *ip = (const unsigned char *)&peer->sin_addr;
    if (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)) {
        if (baidu_router_address(host, peer)) log_line("http: %s recovered a public address from the local router", host);
        else log_line("http: %s local-router lookup failed", host);
    }
}
#endif

static int open_socket(const char *host, const char *port, http_info_t *info)
{
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *addresses = NULL;
    if (getaddrinfo(host, port, &hints, &addresses) != 0 || !addresses) {
        snprintf(info->error, sizeof(info->error), "%s: name not found", host);
        return -1;
    }
#ifdef PSDM_BAIDU_ROUTER_DNS
    baidu_check_fake_ip(host, addresses);
#endif
    int fd = -1;
    for (const struct addrinfo *ai = addresses; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        int window = 512 * 1024;
        struct timeval timeout = { 20, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &window, sizeof(window));
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#ifdef SO_NOSIGPIPE
        int no_signal = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_signal, sizeof(no_signal));
#endif
        int connected = 0;
        if (flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0) {
            int r = connect(fd, ai->ai_addr, ai->ai_addrlen);
            if (r == 0) connected = 1;
            else if (errno == EINPROGRESS) {
                struct pollfd ready = { .fd = fd, .events = POLLOUT };
                int error = 0;
                socklen_t error_size = sizeof(error);
                connected = poll(&ready, 1, 15000) > 0 &&
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_size) == 0 && error == 0;
            }
        }
        if (connected && fcntl(fd, F_SETFL, flags) == 0) {
            if (!strcmp(host, "passport.baidu.com")) {
                char address[INET_ADDRSTRLEN];
                const struct sockaddr_in *peer = (const struct sockaddr_in *)ai->ai_addr;
                if (inet_ntop(AF_INET, &peer->sin_addr, address, sizeof(address)))
                    log_line("http: baidu passport connected to %s", address);
            }
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(addresses);
    if (fd < 0) snprintf(info->error, sizeof(info->error), "%s: no connection", host);
    return fd;
}

#ifdef PSDM_VERIFIED_TLS
static int tls_send(void *io, const unsigned char *data, size_t n)
{
    ssize_t r = socket_send(*(const int *)io, data, n);
    return r >= 0 ? (int)r : MBEDTLS_ERR_NET_SEND_FAILED;
}

static int tls_recv(void *io, unsigned char *data, size_t n)
{
    ssize_t r = socket_recv(*(const int *)io, data, n);
    if (r >= 0) return (int)r;
    return errno == EAGAIN || errno == EWOULDBLOCK ? MBEDTLS_ERR_SSL_TIMEOUT : MBEDTLS_ERR_NET_RECV_FAILED;
}

static int verify_socket(http_conn_t *c, const char *host, http_info_t *info)
{
    if (root_count <= 0) {
        info->cert_error = 1;
        snprintf(info->error, sizeof(info->error), "verified HTTPS certificate store is unavailable");
        return 0;
    }
    c->tls = calloc(1, sizeof(*c->tls));
    if (!c->tls) {
        snprintf(info->error, sizeof(info->error), "out of memory");
        return 0;
    }
    mbedtls_ssl_init(c->tls);
    int r = mbedtls_ssl_setup(c->tls, &tls_config);
    if (r == 0) r = mbedtls_ssl_set_hostname(c->tls, host);
    if (r == 0) {
        mbedtls_ssl_set_bio(c->tls, &c->fd, tls_send, tls_recv, NULL);
        r = mbedtls_ssl_handshake(c->tls);
    }
    if (r == 0) return 1;
    info->cert_error = r == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    char reason[80];
    mbedtls_strerror(r, reason, sizeof(reason));
    snprintf(info->error, sizeof(info->error), "%.78s: %s (0x%04x)", host, reason, (unsigned)-r);
    return 0;
}
#endif

static int transport_read(http_conn_t *c, void *data, size_t n)
{
#ifdef PSDM_VERIFIED_TLS
    if (c->tls) {
        int r = mbedtls_ssl_read(c->tls, data, n);
        if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
        return r >= 0 ? r : -1;
    }
#endif
    return (int)socket_recv(c->fd, data, n);
}

static int transport_write(http_conn_t *c, const char *data, size_t n)
{
    while (n) {
        ssize_t sent;
#ifdef PSDM_VERIFIED_TLS
        if (c->tls) sent = mbedtls_ssl_write(c->tls, (const unsigned char *)data, n);
        else
#endif
            sent = socket_send(c->fd, data, n);
        if (sent <= 0) return 0;
        n -= (size_t)sent;
        data += sent;
    }
    return 1;
}

static http_conn_t *socket_open(http_sess_t *s, const char *url, const char *range, const sent_t *sent,
                                const char *form, http_info_t *info)
{
    const int secure = !strncmp(url, "https://", 8);
#ifndef PSDM_VERIFIED_TLS
    if (secure) {
        snprintf(info->error, sizeof(info->error), "the PC build speaks plain HTTP only");
        return NULL;
    }
#endif
    if (!secure && strncmp(url, "http://", 7)) return NULL;
    char host[256], port[8], origin[288];
    snprintf(port, sizeof(port), "%s", secure ? "443" : "80");
    url_origin(url, origin, sizeof(origin));
    const char *h = url + (secure ? 8 : 7);
    size_t hl = strcspn(h, "/?#");
    if (!hl || hl >= sizeof(host)) return NULL;
    const char *path = h + hl;
    snprintf(host, sizeof(host), "%.*s", (int)hl, h);
    char *colon = strchr(host, ':');
    if (colon) {
        snprintf(port, sizeof(port), "%s", colon + 1);
        *colon = 0;
    }
    int use_sess = s && !secure && !form && !sent->method && !s->no_reuse &&
                   !__atomic_load_n(&g_reuse_disabled, __ATOMIC_RELAXED);
    for (int attempt = 0; attempt < 2; attempt++) {
        int fd = -1, reused = 0;
        if (use_sess && s->fd >= 0) {
            if (!strcmp(s->origin, origin)) {
                fd = s->fd;
                reused = 1;
            } else {
                sess_close_conn(s);
            }
        }
        if (!reused) {
            if (use_sess) sess_close_conn(s);
            fd = open_socket(host, port, info);
            if (fd < 0) return NULL;
            if (use_sess) {
                s->fd = fd;
                snprintf(s->origin, sizeof(s->origin), "%s", origin);
            }
        }
        http_conn_t *c = calloc(1, sizeof(*c));
        if (c) c->buf = malloc(HDR_MAX + 1);
        if (!c || !c->buf) {
            free(c);
            if (use_sess) sess_close_conn(s);
            else close(fd);
            snprintf(info->error, sizeof(info->error), "out of memory");
            return NULL;
        }
        c->sess = use_sess ? s : NULL;
        c->reused = reused;
        c->fd = fd;
#ifdef PSDM_VERIFIED_TLS
        if (secure && !verify_socket(c, host, info)) {
            conn_free(c, 0);
            return NULL;
        }
#endif
        if (!strcmp(host, "passport.baidu.com") && !strncmp(path, "/channel/unicast?", 17)) {
            struct timeval poll_timeout = { 37, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &poll_timeout, sizeof(poll_timeout));
        }
        const char *method = form ? "POST" : (sent->method ? sent->method : "GET");
        const char *body_ptr = form ? form : sent->body;
        size_t body_len = form ? strlen(form) : (sent->body ? sent->body_len : 0);
        const char *ctype = form ? "application/x-www-form-urlencoded" : (sent->type ? sent->type : "application/octet-stream");
        char *req = malloc(REQ_MAX);
        int n = !req ? -1 : snprintf(req, REQ_MAX, "%s %s%s HTTP/1.1\r\nHost: %.*s\r\nUser-Agent: %s\r\n%s%s%s%s%s%s%s%s%s%s%s%sConnection: %s\r\n",
                         method,
                         *path == '/' ? "" : "/", path, (int)hl, h, sent->agent, range ? "Range: " : "", range ? range : "",
                         range ? "\r\n" : "", sent->cookie ? "Cookie: " : "", sent->cookie ? sent->cookie : "", sent->cookie ? "\r\n" : "",
                         sent->auth ? "Authorization: " : "", sent->auth ? sent->auth : "", sent->auth ? "\r\n" : "",
                         sent->referer[0] ? "Referer: " : "", sent->referer, sent->referer[0] ? "\r\n" : "",
                         use_sess ? "keep-alive" : "close");
        if (n > 0 && (size_t)n < REQ_MAX) {
            int extra = body_ptr ? snprintf(req + n, REQ_MAX - (size_t)n,
                "Content-Type: %s\r\nContent-Length: %zu\r\n\r\n", ctype, body_len)
                : snprintf(req + n, REQ_MAX - (size_t)n, "\r\n");
            n = extra < 0 ? -1 : n + extra;
        }
        int went = n > 0 && (size_t)n < REQ_MAX && transport_write(c, req, (size_t)n) &&
                   (!body_ptr || !body_len || transport_write(c, body_ptr, body_len));
        free(req);
        if (!went) {
            int aborted = c->aborted;
            snprintf(info->error, sizeof(info->error), "%s: send failed", host);
            conn_free(c, 0);
            if (reused && attempt == 0 && !aborted) continue;
            return NULL;
        }
        size_t got = 0;
        char *end = NULL;
        while (got < HDR_MAX) {
            int r = transport_read(c, c->buf + got, HDR_MAX - got);
            if (r <= 0) break;
            got += (size_t)r;
            c->buf[got] = 0;
            if ((end = strstr(c->buf, "\r\n\r\n")) != NULL) break;
        }
        if (!end || sscanf(c->buf, "HTTP/%*s %d", &c->status) != 1) {
            int aborted = c->aborted;
            snprintf(info->error, sizeof(info->error), "%s: %s", host, got ? "bad answer" : "connection closed");
            conn_free(c, 0);
            if (reused && attempt == 0 && !aborted) continue;
            return NULL;
        }
        c->hdrs = c->buf;
        c->hdr_len = (size_t)(end - c->buf) + 2;
        c->body_off = (size_t)(end - c->buf) + 4;
        c->body_len = got - c->body_off;
        char v[64];
        c->remaining = http_header(c->hdrs, c->hdr_len, "Content-Length", v, sizeof(v)) ? strtoll(v, NULL, 10) : -1;
        if (http_header(c->hdrs, c->hdr_len, "Transfer-Encoding", v, sizeof(v))) {
            if (strcasecmp(v, "chunked") != 0 || c->remaining >= 0) {
                snprintf(info->error, sizeof(info->error), "unsupported HTTP body framing");
                conn_free(c, 0);
                return NULL;
            }
            c->chunked = 1;
        }
        if (reused) __atomic_add_fetch(&g_reuse_ok, 1, __ATOMIC_RELAXED);
        else __atomic_add_fetch(&g_reuse_fresh, 1, __ATOMIC_RELAXED);
        if (attempt == 1 && use_sess) reuse_record_fallback(&s->reuse_fails, &s->no_reuse, info->error);
        return c;
    }
    return NULL;
}

static int body_read(http_conn_t *c, void *buf, size_t n)
{
    if (!c->body_len) return transport_read(c, buf, n);
    size_t k = c->body_len < n ? c->body_len : n;
    memcpy(buf, c->buf + c->body_off, k);
    c->body_off += k;
    c->body_len -= k;
    return (int)k;
}

static int chunk_line(http_conn_t *c, char *line, size_t size)
{
    for (size_t i = 0; i < size - 1; i++) {
        if (body_read(c, line + i, 1) != 1) return 0;
        if (line[i] == '\n') {
            if (!i || line[i - 1] != '\r') return 0;
            line[i - 1] = 0;
            return 1;
        }
    }
    return 0;
}

static int chunk_read(http_conn_t *c, void *buf, size_t n)
{
    if (c->chunk_end) return 0;
    if (c->chunk_left == 0) {
        char line[1024], *end;
        if (c->remaining == 0 && (!chunk_line(c, line, sizeof(line)) || *line)) return -1;
        if (!chunk_line(c, line, sizeof(line)) || !isxdigit((unsigned char)*line)) return -1;
        errno = 0;
        c->chunk_left = strtoll(line, &end, 16);
        if (errno == ERANGE || (*end && *end != ';')) return -1;
        if (c->chunk_left == 0) {
            for (int i = 0; i < 64 && chunk_line(c, line, sizeof(line)); i++) {
                if (!*line) { c->chunk_end = 1; return 0; }
            }
            return -1;
        }
        c->remaining = 0;  /* Subsequent chunks have a CRLF after their payload. */
    }
    if ((long long)n > c->chunk_left) n = (size_t)c->chunk_left;
    int r = body_read(c, buf, n);
    if (r <= 0) return -1;
    c->chunk_left -= r;
    return r;
}

int http_read(http_conn_t *c, void *buf, size_t n)
{
    if (!n) return 0;
#ifdef __PROSPERO__
    if (c->fd < 0) {
        int r = sceHttpReadData(c->req, buf, n);
        return r < 0 ? -1 : r;
    }
#endif
    if (c->chunked) return chunk_read(c, buf, n);
    if (c->remaining == 0) return 0;
    if (c->remaining > 0 && (long long)n > c->remaining) n = (size_t)c->remaining;
    int got = body_read(c, buf, n);
    if (c->remaining > 0) {
        if (got <= 0) return -1;
        c->remaining -= got;
    }
    return got;
}

void http_abort(http_conn_t *c)
{
    if (!c) return;
    c->aborted = 1;
    if (c->fd >= 0) shutdown(c->fd, SHUT_RDWR);
#ifdef __PROSPERO__
    else if (c->req >= 0) sceHttpAbortRequest(c->req);
#endif
}

void http_close_reuse(http_conn_t *c, int reusable)
{
    if (!c) return;
    int keep = reusable && c->sess && !c->aborted && !c->sess->no_reuse &&
               !__atomic_load_n(&g_reuse_disabled, __ATOMIC_RELAXED) &&
               (c->status == 200 || c->status == 206) && !header_says_close(c->hdrs, c->hdr_len);
    if (c->fd >= 0) {
        if (c->chunked || c->remaining != 0) keep = 0;
#ifdef PSDM_VERIFIED_TLS
        if (c->tls) keep = 0;
#endif
    }
    conn_free(c, keep);
}

void http_close(http_conn_t *c)
{
    http_close_reuse(c, 0);
}

static http_conn_t *open_once(http_sess_t *s, const char *url, const char *range, int insecure, const sent_t *sent, http_info_t *info)
{
#ifdef __PROSPERO__
    if (insecure || strncmp(url, "https://", 8)) return native_open(s, url, range, insecure, sent, info);
#else
    (void)insecure;
#endif
    return socket_open(s, url, range, sent, NULL, info);
}

http_conn_t *http_baidu_request(const char *url, const char *form, const char *cookie, const char *referer, int *status,
                               void (*headers)(void *, const char *, size_t), void *context)
{
    int oauth = !strncmp(url, "https://openapi.baidu.com/oauth/2.0/", sizeof("https://openapi.baidu.com/oauth/2.0/") - 1);
    sent_t sent = { .agent = referer ? "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36" : BAIDU_AGENT,
                    .cookie = cookie && *cookie ? cookie : NULL };
    if ((!strncmp(url, "https://passport.baidu.com/", 27) ||
         !strncmp(url, "https://pan.baidu.com/", 22) || (oauth && (!cookie || !*cookie))) &&
        plain_text(url) && !strpbrk(url, " #\\") &&
        (!cookie || plain_text(cookie)) &&
        (!referer || (strlen(referer) < sizeof(sent.referer) && plain_text(referer) &&
                      !strpbrk(referer, " #\\") && !strncmp(referer, "https://pan.baidu.com/", 22)))) {
        snprintf(sent.referer, sizeof(sent.referer), "%s", referer ? referer : "https://pan.baidu.com/");
        http_info_t info = { 0 };
        http_conn_t *c = socket_open(NULL, url, NULL, &sent, form, &info);
        if (c) {
            *status = c->status;
            if (headers) headers(context, c->hdrs, c->hdr_len);
            return c;
        }
        log_line("http: baidu metadata connection failed: %s", info.error[0] ? info.error : "invalid request");
    }
    *status = 0;
    return NULL;
}

int http_baidu_ticket(const char *url, const char *token, char *out, size_t capacity)
{
    static const char pcs[] = "https://d.pcs.baidu.com/";
    static const char pan[] = "https://pan.baidu.com/rest/";
    if (!out || !capacity || !url || !token || !*token ||
        (strncmp(url, pcs, sizeof(pcs) - 1) && strncmp(url, pan, sizeof(pan) - 1)) ||
        !http_cloud_opts(HTTP_BAIDU, url, NULL) ||
        strspn(token, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-") != strlen(token)) return 0;
    char *input = malloc(2 * HTTP_URL_MAX);
    if (!input) return 0;
    char *location = input + HTTP_URL_MAX;
    int n = snprintf(input, HTTP_URL_MAX, "%s%caccess_token=%s", url, strchr(url, '?') ? '&' : '?', token);
    sent_t sent = { .agent = BAIDU_AGENT };
    http_info_t info = { 0 };
    http_conn_t *c = n > 0 && n < HTTP_URL_MAX ? socket_open(NULL, input, "bytes=0-0", &sent, NULL, &info) : NULL;
    int ok = c && (c->status == 302 || c->status == 303 || c->status == 307 || c->status == 308) &&
             http_header(c->hdrs, c->hdr_len, "Location", location, HTTP_URL_MAX) &&
             strlen(location) < HTTP_URL_MAX - 1 && http_url_resolve(url, location, out, capacity) &&
             !strstr(out, token) && http_cloud_opts(HTTP_BAIDU, out, NULL);
    http_close(c);
    memset(input, 0, 2 * HTTP_URL_MAX);
    free(input);
    return ok;
}

/* ---------------------------------------------------------------- redirects (both builds) */

static uint64_t url_hash(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) h = (h ^ (unsigned char)*s) * 1099511628211ULL;
    return h;
}

http_conn_t *http_get_reuse(http_sess_t *s, const char *url, long long start, long long end, int insecure,
                            const http_opts_t *opts, const char *site, http_info_t *info, char *final_url,
                            size_t final_n)
{
    char range[64], where[256];
    sent_t sent;
    char *cur = malloc(3 * HTTP_URL_MAX);
    http_conn_t *c = NULL;
    memset(info, 0, sizeof(*info));
    if (!cur) {
        snprintf(info->error, sizeof(info->error), "out of memory");
        return NULL;
    }
    char *next = cur + HTTP_URL_MAX, *loc = next + HTTP_URL_MAX;
    info->length = info->range_start = info->range_end = info->range_total = -1;
    if (opts && opts->source != HTTP_WEB && !http_cloud_opts(opts->source, url, NULL)) {
        snprintf(info->error, sizeof(info->error), "the download link does not match its configured source");
        free(cur);
        return NULL;
    }
    if (start >= 0) {
        if (end >= 0) snprintf(range, sizeof(range), "bytes=%lld-%lld", start, end);
        else snprintf(range, sizeof(range), "bytes=%lld-", start);
    }
    snprintf(cur, HTTP_URL_MAX, "%s", url);
    /* The addresses of this chain: one that comes back answers the same again, and only spent the hops
     * while a link of an open page was looked for (PS5, 17 Dec) */
    uint64_t seen[MAX_HOPS + 2];
    int nseen = 0;
    seen[nseen++] = url_hash(cur);
    int hop = 0;
    for (;;) {
        if (hop++ > MAX_HOPS) {
            snprintf(info->error, sizeof(info->error), "more than %d redirects", MAX_HOPS);
            break;
        }
        pick_headers(opts, site, cur, &sent);
        c = open_once(s, cur, start >= 0 ? range : NULL, insecure, &sent, info);
        if (!c) break;
        info->status = c->status;
        if (c->status >= 300 && c->status < 400 && http_header(c->hdrs, c->hdr_len, "Location", loc, HTTP_URL_MAX)) {
            http_close(c);
            c = NULL;
            if (!http_url_resolve(cur, loc, next, HTTP_URL_MAX)) {
                snprintf(info->error, sizeof(info->error), "redirect to an unusable address");
                break;
            }
            if (!insecure && !strncmp(cur, "https://", 8) && strncmp(next, "https://", 8)) {
                snprintf(info->error, sizeof(info->error), "HTTPS verification refused a redirect to HTTP");
                break;
            }
            if (opts && opts->source != HTTP_WEB &&
                (opts->source == HTTP_CLOUD_RELAY || !http_cloud_opts(opts->source, next, NULL))) {
                snprintf(info->error, sizeof(info->error), "the download redirected outside its configured source");
                break;
            }
            http_url_for_log(next, where, sizeof(where));
            uint64_t h = url_hash(next);
            int again = 0;
            for (int i = 0; i < nseen; i++) again |= seen[i] == h;
            if (again) {
                log_line("http: %d redirect back to %s, a loop: stopped", info->status, where);
                snprintf(info->error, sizeof(info->error), "the redirects go round in a loop");
                break;
            }
            if (nseen < MAX_HOPS + 2) seen[nseen++] = h;
            log_line("http: %d redirect to %s", info->status, where);
            memmove(cur, next, HTTP_URL_MAX);
            continue;
        }
        if (c->status < 200 || c->status >= 300) {
            url_host(cur, where, sizeof(where));
            if (c->status == 429) {
                char value[32], *end;
                if (http_header(c->hdrs, c->hdr_len, "Retry-After", value, sizeof(value)) && isdigit((unsigned char)value[0])) {
                    long seconds = strtol(value, &end, 10);
                    if (!*end) info->retry_after_s = seconds > 120 ? 121 : (int)seconds;
                }
            }
            /* Sites that check for a browser answer a page's link with a page and one of these */
            if (c->status == 401 || c->status == 403 || c->status == 503) read_kind(c->hdrs, c->hdr_len, info);
            snprintf(info->error, sizeof(info->error), "%s answered HTTP %d", where, c->status);
            http_close(c);
            c = NULL;
            break;
        }
        read_info(c->hdrs, c->hdr_len, info);
        if (final_url) snprintf(final_url, final_n, "%s", cur);
        break;
    }
    free(cur);
    return c;
}

http_conn_t *http_get(const char *url, long long start, long long end, int insecure, const http_opts_t *opts,
                      const char *site, http_info_t *info, char *final_url, size_t final_n)
{
    return http_get_reuse(NULL, url, start, end, insecure, opts, site, info, final_url, final_n);
}

int http_call(const char *method, const char *url, int insecure, const char *auth, const char *type, const char *body, size_t body_len,
              char *out, size_t n, int *status, char *err, size_t errn)
{
    http_info_t info;
    sent_t sent;
    memset(&info, 0, sizeof(info));
    memset(&sent, 0, sizeof(sent));
    sent.agent = USER_AGENT;
    sent.auth = auth && auth[0] ? auth : NULL;
    sent.method = method;
    sent.type = type;
    sent.body = body;
    sent.body_len = body_len;
    out[0] = 0;
    *status = 0;
    http_conn_t *c = open_once(NULL, url, NULL, insecure, &sent, &info);
    if (!c) {
        snprintf(err, errn, "%s", info.error);
        return 0;
    }
    *status = c->status;
    size_t got = 0;
    int r;
    while (got + 1 < n && (r = http_read(c, out + got, n - 1 - got)) > 0) got += (size_t)r;
    out[got] = 0;
    http_close(c);
    return 1;
}
