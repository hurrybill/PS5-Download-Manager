#include "baidu.h"
#include "dl.h"
#include "fs.h"
#include "http.h"
#include "log.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define PASSPORT "https://passport.baidu.com/"
#define DRIVE "https://pan.baidu.com/"
#define OPENAPI "https://openapi.baidu.com/oauth/2.0/"
#define QR_MS 120000
#define SESSION_MS 900000
#define PAGE_SIZE 50
#define RESPONSE_MAX (256 * 1024)
#define SHARE_HTML_MAX (4 * 1024 * 1024)
#define QR_MAX (48 * 1024)

enum phase { IDLE, WAITING, SCANNED, CONNECTED, EXPIRED };
enum action { START, POLL, LIST, ADD };
enum response_mode { API_SUCCESS, ACCEPT_REDIRECT, OAUTH_RESPONSE };

typedef struct {
    char id[24], name[256], path[1024];
    long long size;
    int directory;
} entry_t;

typedef struct {
    char cookie[6][2048];
} response_t;

static const char *const cookies[] = { "BAIDUID", "BAIDUID_BFESS", "BIDUPSID", "BDUSS", "BDUSS_BFESS", "STOKEN" };
static const char *const phases[] = { "idle", "waiting", "scanned", "connected", "expired" };
static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int busy, stopping;
static struct {
    char owner[33], sign[1024], cookie[4096], passport_cookie[4096];
    char image[4 * ((QR_MAX + 2) / 3) + 40];
    enum phase phase;
    long long deadline, next_poll, last_seen;
    int account_mode, oauth_interval;
    long long oauth_expiry;
    char oauth_key[128], oauth_secret[256], oauth_code[1024], oauth_user_code[40], oauth_token[2048];
    char share[129], code[5], share_id[24], uk[24], share_key[2048];
    char url[HTTP_URL_MAX], parent[1024], dir[FS_PATH_MAX], file_id[24];
    entry_t entries[PAGE_SIZE], previous[PAGE_SIZE];
    size_t count;
    int page, has_more, connections, added;
    char error[192];
    enum action action;
} session;

static void random_id(char out[33])
{
    unsigned char bytes[16];
    arc4random_buf(bytes, sizeof(bytes));
    for (size_t i = 0; i < sizeof(bytes); ++i) snprintf(out + 2 * i, 3, "%02x", (unsigned)bytes[i]);
}

static int within(const char *s, const char *chars, size_t min, size_t max)
{
    size_t n = strlen(s);
    return n >= min && n <= max && strspn(s, chars) == n;
}

/* Reject oversized strings instead of accepting a truncated file identity or URL. */
static int field(const char *obj, const char *key, char *out, size_t n)
{
    return json_str(obj, key, out, n) && strlen(out) < n - 1;
}

static int id_field(const char *obj, const char *key, char out[24])
{
    if (!field(obj, key, out, 24)) {
        long long id = json_num(obj, key, -1);
        if (id <= 0) return 0;
        snprintf(out, 24, "%lld", id);
    }
    return within(out, "0123456789", 1, 20);
}

static long long file_number(const char *row, const char *key, long long fallback)
{
    char text[24], *end;
    const char *value = json_get(row, key);
    if (!value) return fallback;
    if (*value == '"') {
        if (!field(row, key, text, sizeof(text)) || !within(text, "0123456789", 1, 19)) return fallback;
        value = text;
    }
    errno = 0;
    long long result = strtoll(value, &end, 10);
    return end == value || errno || (*end && !strchr(",}] \r\t\n", *end)) ? fallback : result;
}

static int share_ref(const char *url, const char *code, char id[129], char pin[5])
{
    const char prefix[] = DRIVE "s/";
    if (strncmp(url, prefix, sizeof(prefix) - 1)) return 0;
    const char *start = url + sizeof(prefix) - 1;
    size_t n = strspn(start, alphabet);
    if (n < 2 || n >= 129 || *start != '1') return 0;
    const char *suffix = start + n;
    if (*suffix == '/') ++suffix;
    if (*suffix && *suffix != '?' && *suffix != '#') return 0;
    const char *key = code;
    if (!*key) {
        for (const char *p = suffix; *p == '?' || *p == '&';) {
            ++p;
            if (!strncmp(p, "pwd=", 4)) {
                key = p + 4;
                if (strcspn(key, "&#") != 4) return 0;
                break;
            }
            p += strcspn(p, "&#");
        }
    }
    size_t len = *key ? 4 : 0;
    if (len && (strspn(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") != len ||
                (key == code && strlen(code) != len))) return 0;
    memcpy(id, start, n);
    id[n] = 0;
    memcpy(pin, key, len);
    pin[len] = 0;
    return 1;
}

static void percent(jb_t *b, const char *value)
{
    for (const unsigned char *p = (const unsigned char *)value; *p && !b->failed; ++p) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
            *p == '-' || *p == '_' || *p == '.' || *p == '~') jb_printf(b, "%c", *p);
        else jb_printf(b, "%%%02X", (unsigned)*p);
    }
}

static void response_headers(void *ctx, const char *headers, size_t size)
{
    response_t *response = ctx;
    for (size_t at = 0; at < size;) {
        size_t end = at;
        while (end < size && headers[end] != '\n') ++end;
        const char *p = headers + at, *line_end = headers + end;
        at = end + 1;
        if (line_end - p <= 11 || strncasecmp(p, "Set-Cookie:", 11)) continue;
        p += 11;
        while (p < line_end && (*p == ' ' || *p == '\t')) ++p;
        int domain_ok = 0;
        for (const char *attr = p; attr < line_end;) {
            const char *sep = memchr(attr, ';', (size_t)(line_end - attr));
            if (!sep) break;
            attr = sep + 1;
            while (attr < line_end && *attr == ' ') ++attr;
            if (line_end - attr < 7 || strncasecmp(attr, "domain=", 7)) continue;
            attr += 7;
            if (attr < line_end && *attr == '.') ++attr;
            static const char domain[] = "baidu.com";
            size_t length = sizeof(domain) - 1;
            domain_ok = (size_t)(line_end - attr) >= length && !strncasecmp(attr, domain, length) &&
                        (attr + length == line_end || strchr("; \t\r", attr[length]));
            break;
        }
        if (!domain_ok) continue;
        for (size_t i = 0; i < sizeof(cookies) / sizeof(*cookies); ++i) {
            size_t n = strlen(cookies[i]);
            if ((size_t)(line_end - p) < n + 1 || strncmp(p, cookies[i], n) || p[n] != '=') continue;
            const char *v = p + n + 1, *e = v;
            while (e < line_end && *e > ' ' && *e < 127 && *e != ';') ++e;
            size_t len = (size_t)(e - v);
            if (len < sizeof(response->cookie[i])) {
                memcpy(response->cookie[i], v, len);
                response->cookie[i][len] = 0;
            }
        }
    }
}

static int error(const char *key)
{
    snprintf(session.error, sizeof(session.error), "%s", key);
    return 0;
}

static char *request_at(const char *url, const char *form, const char *cookie, response_t *response,
                        size_t limit, size_t *length, enum response_mode mode, const char *referer)
{
    int status;
    http_conn_t *c = http_baidu_request(url, form, cookie, referer, &status,
                                       response ? response_headers : NULL, response);
    if (!c) { error("baidu_network"); return NULL; }
    char *data = NULL;
    if (mode == ACCEPT_REDIRECT && status >= 300 && status < 400) {
        data = calloc(1, 1);
    } else if ((status >= 200 && status < 300) || (mode == OAUTH_RESPONSE && status == 400)) {
        data = malloc(limit + 1);
        if (data) {
            size_t got = 0;
            int n;
            do {
                n = http_read(c, data + got, limit + 1 - got);
                if (n > 0) got += (size_t)n;
            } while (n > 0 && got <= limit);
            if (n < 0 || got > limit) { free(data); data = NULL; }
            else {
                data[got] = '\0';
                if (length) *length = got;
            }
        }
    }
    http_close(c);
    if (!data) {
        log_line("baidu: HTTP %d or invalid response body", status);
        error(status == 429 ? "baidu_busy" : "baidu_provider");
    }
    return data;
}

static char *request(const char *url, const char *form, const char *cookie, response_t *response,
                     size_t limit, size_t *length, enum response_mode mode)
{
    return request_at(url, form, cookie, response, limit, length, mode, NULL);
}

static char *object(char *body)
{
    char *p = body ? strchr(body, '{') : NULL;
    char *end = p ? strrchr(p, '}') : NULL;
    if (!end) return NULL;
    end[1] = 0;
    return p;
}

static void decode_html_quotes(char *body)
{
    char *out = body;
    for (const char *p = body; *p;) {
        size_t entity = !strncmp(p, "&quot;", 6) || !strncasecmp(p, "&#x22;", 6) ? 6 :
                        !strncmp(p, "&#34;", 5) ? 5 : 0;
        if (entity) { *out++ = '"'; p += entity; }
        else *out++ = *p++;
    }
    *out = 0;
}

static const char *member_value(const char *after_key)
{
    while (isspace((unsigned char)*after_key)) ++after_key;
    if (*after_key++ != ':') return NULL;
    while (isspace((unsigned char)*after_key)) ++after_key;
    return after_key;
}

static int remember_value(char *out, size_t capacity, const char *value, size_t len)
{
    if (!len || len >= capacity) return 0;
    if (*out) return len == strlen(out) && !memcmp(out, value, len);
    memcpy(out, value, len);
    out[len] = 0;
    return 1;
}

static int extract_share_id(const char *body, const char *key, char out[24])
{
    size_t key_len = strlen(key);
    out[0] = 0;
    for (const char *p = body; (p = strstr(p, key)); p += key_len) {
        const char *value = member_value(p + key_len);
        if (!value) continue;
        int quoted = *value == '"';
        if (quoted) ++value;
        size_t len = strspn(value, "0123456789");
        char end = value[len];
        if (!len || len > 20 || (quoted ? end != '"' : !end || !strchr(" \t\r\n,}]", end)) ||
            !remember_value(out, 24, value, len)) return 0;
    }
    return *out != 0;
}

static int exchange_cookies(char *body, const char *ticket, response_t *response)
{
    const char *session_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/~._=-";
    size_t capacity = sizeof(response->cookie[3]);
    char *bduss = calloc(1, capacity);
    char token[65] = "";
    if (!bduss) return 0;
    int valid_session = 1, valid_token = 1;
    decode_html_quotes(body);
    for (const char *p = body; (p = strstr(p, "\"bduss\"")); p += 7) {
        const char *value = member_value(p + 7);
        if (!value || *value++ != '"') continue;
        size_t len = strspn(value, session_chars);
        if (value[len] != '"' || !remember_value(bduss, capacity, value, len)) valid_session = 0;
    }
    for (const char *p = body; (p = strstr(p, "netdisk#")); p += 8) {
        const char *value = p + 8;
        size_t len = strspn(value, "0123456789abcdefABCDEF");
        if (len != 64 || !remember_value(token, sizeof(token), value, len)) valid_token = 0;
    }
    if (valid_session && valid_token && *bduss && *token && strcmp(bduss, ticket)) {
        memcpy(response->cookie[3], bduss, strlen(bduss) + 1);
        response->cookie[4][0] = 0; /* The older response cookie does not belong to this session. */
        memcpy(response->cookie[5], token, sizeof(token));
    }
    memset(bduss, 0, capacity);
    free(bduss);
    memset(token, 0, sizeof(token));
    return response->cookie[3][0] && strcmp(response->cookie[3], ticket);
}

static void image_encode(const unsigned char *data, size_t n, const char *mime)
{
    const char base64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char *out = session.image + sprintf(session.image, "data:%s;base64,", mime);
    for (size_t i = 0; i < n; i += 3) {
        unsigned a = data[i], b = i + 1 < n ? data[i + 1] : 0, c = i + 2 < n ? data[i + 2] : 0;
        *out++ = base64[a >> 2];
        *out++ = base64[((a & 3) << 4) | (b >> 4)];
        *out++ = i + 1 < n ? base64[((b & 15) << 2) | (c >> 6)] : '=';
        *out++ = i + 2 < n ? base64[c & 63] : '=';
    }
    *out = 0;
}

static int build_cookie(const response_t *headers, size_t count, char *out, size_t capacity)
{
    jb_t jar;
    jb_init(&jar);
    for (size_t i = 0; i < count; ++i)
        if (headers->cookie[i][0]) jb_printf(&jar, "%s%s=%s", jar.len ? "; " : "", cookies[i], headers->cookie[i]);
    int ok = jar.len && !jar.failed && jar.len < capacity;
    if (ok) memcpy(out, jar.buf, jar.len + 1);
    if (jar.buf) memset(jar.buf, 0, jar.len);
    jb_free(&jar);
    return ok;
}

static void fetch_qr(void)
{
    char guid[33], url[HTTP_URL_MAX], image_url[1024];
    random_id(guid);
    snprintf(url, sizeof(url), PASSPORT "v2/api/getqrcode?lp=pc&qrloginfrom=pc&gid=%s"
             "&apiver=v3&tpl=netdisk&tt=%lld&callback=psdmQR", guid, (long long)time(NULL) * 1000);
    response_t *headers = calloc(1, sizeof(*headers));
    if (!headers) { error("baidu_provider"); return; }
    char *body = request(url, NULL, NULL, headers, RESPONSE_MAX, NULL, API_SUCCESS);
    build_cookie(headers, 3, session.passport_cookie, sizeof(session.passport_cookie));
    free(headers);
    char *data = object(body);
    int ok = data && field(data, "sign", session.sign, sizeof(session.sign)) && session.sign[0] &&
             field(data, "imgurl", image_url, sizeof(image_url));
    free(body);
    if (!ok) { if (!session.error[0]) error("baidu_provider"); return; }
    const char *image = image_url;
    if (!strncmp(image, "//", 2)) image += 2;
    snprintf(url, sizeof(url), "%s%s", !strncmp(image, "https://", 8) ? "" : "https://", image);
    size_t n = 0;
    body = !strncmp(url, PASSPORT, sizeof(PASSPORT) - 1)
        ? request(url, NULL, session.passport_cookie, NULL, QR_MAX, &n, API_SUCCESS) : NULL;
    if (body && n >= 8 && !memcmp(body, "\211PNG\r\n\032\n", 8))
        image_encode((unsigned char *)body, n, "image/png");
    else if (body && n >= 3 && !memcmp(body, "\377\330\377", 3))
        image_encode((unsigned char *)body, n, "image/jpeg");
    else if (body && n >= 6 && (!memcmp(body, "GIF89a", 6) || !memcmp(body, "GIF87a", 6)))
        image_encode((unsigned char *)body, n, "image/gif");
    else if (!session.error[0]) error("baidu_provider");
    free(body);
    if (session.image[0]) {
        session.phase = WAITING;
        session.deadline = now_ms() + QR_MS;
        session.next_poll = now_ms() + 2500;
    }
}

static void verify_login(const char *exchange)
{
    jb_t url;
    jb_init(&url);
    long long stamp = (long long)time(NULL);
    jb_printf(&url, PASSPORT "v3/login/main/qrbdusslogin?u=https%%3A%%2F%%2Fpan.baidu.com%%2Fdisk%%2Fmain"
              "&tpl=netdisk&apiver=v3&loginVersion=v4&qrcode=1&callback=psdmQR&v=%lld&tt=%lld&bduss=",
              stamp * 1000, stamp * 1000);
    percent(&url, exchange);
    response_t *headers = calloc(1, sizeof(*headers));
    char *data = headers && !url.failed && url.len < HTTP_URL_MAX
        ? request(url.buf, NULL, session.passport_cookie, headers, RESPONSE_MAX, NULL, ACCEPT_REDIRECT) : NULL;
    int has_cookie = data && exchange_cookies(data, exchange, headers) && build_cookie(headers,
        sizeof(cookies) / sizeof(*cookies), session.cookie, sizeof(session.cookie));
    if (!has_cookie) {
        const char *details = json_get(object(data), "errInfo");
        log_line("baidu: code exchange yielded no account cookie (provider code %lld)",
                 json_num(details, "no", -1));
    }
    if (data) { memset(data, 0, strlen(data)); free(data); }
    if (headers) memset(headers, 0, sizeof(*headers));
    free(headers);
    data = has_cookie ? request(DRIVE "api/loginStatus?clienttype=0&web=1",
                                NULL, session.cookie, NULL, RESPONSE_MAX, NULL, API_SUCCESS) : NULL;
    char *obj = object(data);
    char uid[24];
    int checked = obj && json_num(obj, "errno", -1) == 0 &&
                  (id_field(json_get(obj, "login_info"), "uk", uid) || id_field(obj, "uk", uid));
    if (has_cookie && !checked) {
        free(data);
        data = request(DRIVE "api/user/getinfo?need_selfinfo=1&web=1", NULL, session.cookie,
                       NULL, RESPONSE_MAX, NULL, API_SUCCESS);
        obj = object(data);
        const char *profile, *unused;
        const char *next = json_next(json_get(obj, "records"), &profile);
        checked = obj && json_num(obj, "errno", -1) == 0 && next && !json_next(next, &unused) &&
                  id_field(profile, "uk", uid);
    }
    if (checked) {
        session.phase = CONNECTED;
        session.error[0] = 0;
    }
    if (session.phase != CONNECTED) {
        if (has_cookie) log_line("baidu: account check failed (provider code %lld)", json_num(obj, "errno", -1));
        memset(session.cookie, 0, sizeof(session.cookie));
        session.phase = EXPIRED;
        if (!session.error[0]) error("baidu_auth_failed");
    }
    session.sign[0] = 0;
    session.image[0] = 0;
    memset(session.passport_cookie, 0, sizeof(session.passport_cookie));
    free(data);
    if (url.buf) memset(url.buf, 0, url.len);
    jb_free(&url);
}

static void poll_qr(void)
{
    jb_t query;
    jb_init(&query);
    jb_printf(&query, PASSPORT "channel/unicast?tpl=netdisk&apiver=v3&callback=psdmQR&tt=%lld&channel_id=",
              (long long)time(NULL) * 1000);
    percent(&query, session.sign);
    char *body = !query.failed && query.len < HTTP_URL_MAX
        ? request(query.buf, NULL, session.passport_cookie, NULL, RESPONSE_MAX, NULL, API_SUCCESS) : NULL;
    char unpacked[4096];
    char *data = object(body);
    const char *answer = data ? json_get(data, "channel_v") : NULL;
    if (json_str_at(answer, unpacked, sizeof(unpacked))) answer = unpacked;
    long long status = json_num(answer, "status", -1);
    if (status == 1) session.phase = SCANNED;
    else if (status == 0) {
        char ticket[2048];
        if (field(answer, "v", ticket, sizeof(ticket)) && ticket[0]) verify_login(ticket);
        memset(ticket, 0, sizeof(ticket));
    }
    free(body);
    jb_free(&query);
    session.next_poll = now_ms() + 3000;
}

static int oauth_field(const char *obj, const char *key, char *out, size_t n)
{
    return field(obj, key, out, n) &&
           within(out, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-", 1, n - 2);
}

static void fetch_oauth_code(void)
{
    char url[512];
    snprintf(url, sizeof(url), OPENAPI "device/code?response_type=device_code&openapi=xpansdk"
             "&scope=basic%%2Cnetdisk&client_id=%s", session.oauth_key);
    char *body = request(url, NULL, NULL, NULL, RESPONSE_MAX, NULL, OAUTH_RESPONSE);
    char *data = object(body);
    long long expires = json_num(data, "expires_in", 0), interval = json_num(data, "interval", 5);
    if (expires > 0 && oauth_field(data, "device_code", session.oauth_code, sizeof(session.oauth_code)) &&
        oauth_field(data, "user_code", session.oauth_user_code, sizeof(session.oauth_user_code))) {
        session.deadline = now_ms() + (expires > 1800 ? 1800 : expires) * 1000;
        session.oauth_interval = interval < 5 ? 5 : interval > 30 ? 30 : (int)interval;
        session.next_poll = now_ms() + session.oauth_interval * 1000;
        session.phase = WAITING;
    } else if (!session.error[0]) error("baidu_oauth_client");
    free(body);
}

static void poll_oauth_code(void)
{
    jb_t url;
    jb_init(&url);
    jb_printf(&url, OPENAPI "token?grant_type=device_token&openapi=xpansdk&client_id=%s&client_secret=%s&code=%s",
              session.oauth_key, session.oauth_secret, session.oauth_code);
    char *body = !url.failed && url.len < HTTP_URL_MAX
        ? request(url.buf, NULL, NULL, NULL, RESPONSE_MAX, NULL, OAUTH_RESPONSE) : NULL;
    if (url.buf) memset(url.buf, 0, url.len);
    jb_free(&url);
    char *data = object(body);
    long long expires = json_num(data, "expires_in", 0);
    if (expires > 0 && oauth_field(data, "access_token", session.oauth_token, sizeof(session.oauth_token))) {
        session.oauth_expiry = now_ms() + (expires > 2592000 ? 2592000 : expires) * 1000;
        session.phase = CONNECTED;
        session.oauth_user_code[0] = 0;
        memset(session.oauth_secret, 0, sizeof(session.oauth_secret));
        memset(session.oauth_code, 0, sizeof(session.oauth_code));
        session.error[0] = 0;
    } else if (data) {
        char reason[48];
        if (field(data, "error", reason, sizeof(reason)) && !strcmp(reason, "slow_down")) {
            if (session.oauth_interval < 30) session.oauth_interval += 5;
        } else if (!field(data, "error", reason, sizeof(reason)) || strcmp(reason, "authorization_pending")) {
            session.phase = EXPIRED;
            memset(session.oauth_secret, 0, sizeof(session.oauth_secret));
            memset(session.oauth_code, 0, sizeof(session.oauth_code));
            error("baidu_oauth_client");
        }
    }
    session.next_poll = now_ms() + session.oauth_interval * 1000;
    if (body) {
        memset(body, 0, strlen(body));
        free(body);
    }
}

static int provider_ok(const char *data, const char *operation)
{
    long long code = json_num(data, "errno", -1);
    if (!code) return 1;
    log_line("baidu: %s returned provider error %lld", operation, code);
    if (code == -6 || code == 111 || code == 20016 || code == 20017) {
        session.phase = EXPIRED;
        memset(session.cookie, 0, sizeof(session.cookie));
        memset(session.oauth_token, 0, sizeof(session.oauth_token));
        memset(session.share_key, 0, sizeof(session.share_key));
        return error("baidu_login");
    }
    if (code == -130) return error("baidu_share_denied");
    if (code == 9019) return error("baidu_download_verification");
    if (code == 31090) return error("baidu_direct_unavailable");
    if (code == -62 || code == -20 || code == 4) return error("baidu_verification");
    return error("baidu_share_failed");
}

static int load_entries(const char *data)
{
    size_t count = 0;
    const char *cursor = json_get(data, "list"), *row;
    if (!cursor || *cursor != '[') {
        log_line("baidu: share response has no file array");
        return error("baidu_provider");
    }
    while ((cursor = json_next(cursor, &row))) {
        if (count == PAGE_SIZE) return error("baidu_provider");
        entry_t *e = &session.previous[count++];
        memset(e, 0, sizeof(*e));
        if (!id_field(row, "fs_id", e->id) || !field(row, "server_filename", e->name, sizeof(e->name)) ||
            !fs_name_ok(e->name)) {
            log_line("baidu: share row %zu does not have a usable identity/name", count);
            return error("baidu_provider");
        }
        e->directory = json_bool(row, "isdir", (int)file_number(row, "isdir", 0));
        e->size = file_number(row, "size", -1);
        if ((e->directory && (!field(row, "path", e->path, sizeof(e->path)) || e->path[0] != '/')) ||
            (!e->directory && e->size < 0)) {
            log_line("baidu: share row %zu does not have a usable %s", count, e->directory ? "folder path" : "size");
            return error("baidu_provider");
        }
    }
    memcpy(session.entries, session.previous, count * sizeof(entry_t));
    session.count = count;
    session.has_more = json_bool(data, "has_more", count == PAGE_SIZE);
    return 1;
}

static char *share_request(const char *url, const char *form, size_t limit)
{
    char referer[sizeof(DRIVE "s/") + sizeof(session.share)];
    snprintf(referer, sizeof(referer), DRIVE "s/%s", session.share);
    jb_t cookie;
    jb_init(&cookie);
    jb_printf(&cookie, "%s", session.cookie);
    if (session.share_key[0]) jb_printf(&cookie, "; BDCLND=%s", session.share_key);
    char *body = !cookie.failed && strlen(url) < HTTP_URL_MAX
        ? request_at(url, form, cookie.buf, NULL, limit, NULL, API_SUCCESS, referer) : NULL;
    if (cookie.buf) memset(cookie.buf, 0, cookie.len);
    jb_free(&cookie);
    if (!body && !session.error[0]) error("baidu_provider");
    return body;
}

static int read_share_identity(void)
{
    char url[512], referer[256];
    memset(session.share_key, 0, sizeof(session.share_key));
    if (session.code[0]) {
        char form[80];
        snprintf(url, sizeof(url), DRIVE "share/verify?surl=%s&t=%lld&channel=chunlei&web=1&app_id=250528&clienttype=0",
                 session.share + 1, (long long)time(NULL) * 1000);
        snprintf(referer, sizeof(referer), DRIVE "share/init?surl=%s", session.share + 1);
        snprintf(form, sizeof(form), "pwd=%s&vcode=&vcode_str=", session.code);
        char *body = request_at(url, form, session.cookie, NULL, RESPONSE_MAX, NULL, API_SUCCESS, referer);
        char *obj = object(body);
        int ok = obj && provider_ok(obj, "access code check") &&
            field(obj, "randsk", session.share_key, sizeof(session.share_key)) && session.share_key[0];
        for (const unsigned char *p = (const unsigned char *)session.share_key; ok && *p; ++p)
            if (*p < 33 || *p > 126 || strchr(";\",\\", *p)) ok = 0;
        if (body) { memset(body, 0, strlen(body)); free(body); }
        if (!ok) {
            memset(session.share_key, 0, sizeof(session.share_key));
            if (!session.error[0]) error("baidu_share_failed");
            return 0;
        }
    }
    snprintf(url, sizeof(url), DRIVE "s/%s", session.share);
    char *body = share_request(url, NULL, SHARE_HTML_MAX);
    if (!body) return 0;
    decode_html_quotes(body);
    int ok = extract_share_id(body, "\"shareid\"", session.share_id) &&
             extract_share_id(body, "\"share_uk\"", session.uk);
    free(body);
    if (!ok) {
        session.share_id[0] = session.uk[0] = 0;
        memset(session.share_key, 0, sizeof(session.share_key));
        error("baidu_share_failed");
    }
    return ok;
}

static void list_share(void)
{
    session.count = 0;
    session.has_more = 0;
    if ((!session.share_id[0] || !session.uk[0]) && !read_share_identity()) return;
    jb_t url;
    jb_init(&url);
    jb_printf(&url, DRIVE "share/list?uk=%s&shareid=%s&order=name&web=1&page=%d&num=%d&app_id=250528&clienttype=0%s&dir=",
              session.uk, session.share_id, session.page, PAGE_SIZE, session.parent[0] ? "" : "&root=1");
    percent(&url, session.parent[0] ? session.parent : "/");
    char *body = !url.failed ? share_request(url.buf, NULL, RESPONSE_MAX) : NULL;
    jb_free(&url);
    char *obj = object(body);
    if (obj && provider_ok(obj, "share listing")) load_entries(obj);
    else if (!session.error[0]) error("baidu_provider");
    free(body);
}

static const entry_t *find(const char *id)
{
    for (size_t i = 0; i < session.count; ++i)
        if (!strcmp(session.entries[i].id, id)) return &session.entries[i];
    return NULL;
}

static int probe_file(const char *url, long long size)
{
    http_opts_t *opts = malloc(sizeof(*opts));
    int ok = 0;
    if (opts && http_cloud_opts(HTTP_BAIDU, url, opts)) {
        http_info_t info;
        http_conn_t *c = http_get(url, 0, 0, 0, opts, url, &info, NULL, 0);
        unsigned char byte;
        ok = c && !info.page && info.status == 206 && info.range_start == 0 && info.range_end == 0 &&
             info.range_total == size && http_read(c, &byte, 1) == 1;
        if (c) http_close(c);
    }
    free(opts);
    return ok;
}

static void list_account(void)
{
    jb_t url;
    jb_init(&url);
    jb_printf(&url, DRIVE "rest/2.0/xpan/file?method=list&openapi=xpansdk&access_token=%s"
              "&start=%d&limit=%d&dir=", session.oauth_token, (session.page - 1) * PAGE_SIZE, PAGE_SIZE);
    percent(&url, session.parent[0] ? session.parent : "/");
    char *body = !url.failed && url.len < HTTP_URL_MAX
        ? request(url.buf, NULL, NULL, NULL, RESPONSE_MAX, NULL, API_SUCCESS) : NULL;
    if (url.buf) memset(url.buf, 0, url.len);
    jb_free(&url);
    char *data = object(body);
    if (data && provider_ok(data, "account listing")) load_entries(data);
    else if (!session.error[0]) error("baidu_provider");
    if (session.error[0]) { session.count = 0; session.has_more = 0; }
    free(body);
}

static void queue_verified(const char *link, const entry_t *entry)
{
    if (!probe_file(link, entry->size)) {
        error("baidu_direct_unavailable");
        return;
    }
    pthread_mutex_lock(&lock);
    if (!stopping)
        session.added = dl_add_cloud(HTTP_BAIDU, link, session.dir, entry->name, session.connections, entry->size,
                                     session.error, sizeof(session.error));
    pthread_mutex_unlock(&lock);
}

static void queue_account_file(void)
{
    const entry_t *entry = find(session.file_id);
    if (!entry || entry->directory || entry->size <= 0) { error("baidu_select"); return; }
    char *url = malloc(3 * HTTP_URL_MAX);
    if (!url) { error("baidu_provider"); return; }
    char *link = url + HTTP_URL_MAX, *ticket = link + HTTP_URL_MAX;
    int n = snprintf(url, HTTP_URL_MAX, DRIVE "rest/2.0/xpan/multimedia?method=filemetas&openapi=xpansdk"
                     "&dlink=1&fsids=%%5B%s%%5D&access_token=%s", entry->id, session.oauth_token);
    char *body = n > 0 && n < HTTP_URL_MAX ? request(url, NULL, NULL, NULL, RESPONSE_MAX, NULL, API_SUCCESS) : NULL;
    char *data = object(body);
    const char *item = NULL, *unused;
    const char *list = data && provider_ok(data, "account file metadata") ? json_get(data, "list") : NULL;
    const char *next = json_next(list, &item);
    char id[24];
    if (next && !json_next(next, &unused) && id_field(item, "fs_id", id) && !strcmp(id, entry->id) &&
        file_number(item, "size", -1) == entry->size && field(item, "dlink", link, HTTP_URL_MAX)) {
        if (http_baidu_ticket(link, session.oauth_token, ticket, HTTP_URL_MAX)) queue_verified(ticket, entry);
        else if (!strstr(link, session.oauth_token) && http_cloud_opts(HTTP_BAIDU, link, NULL))
            queue_verified(link, entry);
        else error("baidu_direct_unavailable");
    } else if (!session.error[0]) error("baidu_provider");
    free(body);
    memset(url, 0, 3 * HTTP_URL_MAX);
    free(url);
}

static int download_share_key(char *out)
{
    size_t n = 0;
    for (const char *p = session.share_key; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
            char digits[] = {p[1], p[2], 0};
            c = (unsigned char)strtoul(digits, NULL, 16);
            p += 2;
        }
        if (c < 33 || c > 126) return 0;
        out[n++] = (char)c;
    }
    out[n] = 0;
    return 1;
}

static void queue_file(void)
{
    const entry_t *entry = find(session.file_id);
    if (!entry || !entry->size || entry->directory) { error("baidu_select"); return; }
    if (!session.share_id[0] || !session.uk[0]) { error("baidu_direct_unavailable"); return; }
    char query[1024];
    snprintf(query, sizeof(query), DRIVE "share/tplconfig?surl=%s&fields=sign,timestamp"
             "&channel=chunlei&web=1&app_id=250528&clienttype=0", session.share);
    char *body = share_request(query, NULL, RESPONSE_MAX);
    char *obj = object(body);
    char sign[256], timestamp[24];
    const char *data = obj ? json_get(obj, "data") : NULL;
    int ok = obj && provider_ok(obj, "download signature") && field(data, "sign", sign, sizeof(sign)) && sign[0] &&
             id_field(data, "timestamp", timestamp);
    free(body);
    if (!ok) { if (!session.error[0]) error("baidu_provider"); return; }

    char share_key[sizeof(session.share_key)];
    if (!download_share_key(share_key)) { error("baidu_share_failed"); return; }
    jb_t url, form, extra;
    jb_init(&url);
    jb_init(&form);
    jb_init(&extra);
    jb_printf(&url, DRIVE "api/sharedownload?app_id=250528&channel=chunlei&clienttype=0"
              "&web=1&timestamp=%s&sign=", timestamp);
    percent(&url, sign);
    jb_printf(&extra, "{\"sekey\":");
    jb_str(&extra, share_key);
    jb_printf(&extra, "}");
    jb_printf(&form, "encrypt=0&fid_list=%%5B%s%%5D&primaryid=%s&product=share&type=dlink&uk=%s&extra=",
              entry->id, session.share_id, session.uk);
    if (!extra.failed) percent(&form, extra.buf);
    body = !url.failed && !form.failed && !extra.failed
        ? share_request(url.buf, form.buf, RESPONSE_MAX) : NULL;
    memset(share_key, 0, sizeof(share_key));
    if (form.buf) memset(form.buf, 0, form.len);
    if (extra.buf) memset(extra.buf, 0, extra.len);
    jb_free(&url);
    jb_free(&form);
    jb_free(&extra);
    obj = object(body);
    const char *item, *list = obj && provider_ok(obj, "download link") ? json_get(obj, "list") : NULL;
    const char *after = json_next(list, &item), *unused;
    char provider_id[24];
    char *link = malloc(HTTP_URL_MAX);
    ok = after && !json_next(after, &unused) && link && field(item, "dlink", link, HTTP_URL_MAX) &&
         (!json_get(item, "fs_id") || (id_field(item, "fs_id", provider_id) && !strcmp(provider_id, entry->id))) &&
         (!json_get(item, "size") || file_number(item, "size", -1) == entry->size);
    free(body);
    if (ok) queue_verified(link, entry);
    else if (!session.error[0]) error("baidu_direct_unavailable");
    free(link);
}

static void *work(void *unused)
{
    (void)unused;
    switch (session.action) {
    case START: if (session.account_mode) fetch_oauth_code(); else fetch_qr(); break;
    case POLL: if (session.account_mode) poll_oauth_code(); else poll_qr(); break;
    case LIST: if (session.account_mode) list_account(); else list_share(); break;
    case ADD: if (session.account_mode) queue_account_file(); else queue_file(); break;
    }
    pthread_mutex_lock(&lock);
    session.last_seen = now_ms();
    busy = 0;
    pthread_mutex_unlock(&lock);
    return NULL;
}

static int launch(enum action action)
{
    pthread_t worker;
    session.action = action;
    session.error[0] = 0;
    busy = 1;
    if (!thread_start(&worker, work, NULL, "baidu")) {
        busy = 0;
        return error("baidu_busy");
    }
    pthread_detach(worker);
    return 1;
}

static void reply_state(jb_t *reply)
{
    if (busy) { jb_printf(reply, "{\"ok\":true,\"busy\":true}"); return; }
    jb_printf(reply, "{\"ok\":true,\"state\":\"%s\",\"image\":", phases[session.phase]);
    jb_str(reply, session.image);
    jb_printf(reply, ",\"account\":%s,\"user_code\":", session.account_mode ? "true" : "false");
    jb_str(reply, session.phase == WAITING ? session.oauth_user_code : "");
    jb_printf(reply, ",\"notice\":");
    jb_str(reply, session.error);
    jb_printf(reply, ",\"added\":%d,\"page\":%d,\"inside\":%s,\"next\":%s,\"items\":[",
              session.added, session.page, session.parent[0] ? "true" : "false",
              session.has_more ? "true" : "false");
    for (size_t i = 0; i < session.count; ++i) {
        const entry_t *e = &session.entries[i];
        jb_printf(reply, "%s{\"id\":\"%s\",\"name\":", i ? "," : "", e->id);
        jb_str(reply, e->name);
        jb_printf(reply, ",\"directory\":%s,\"size\":%lld}", e->directory ? "true" : "false", e->size);
    }
    jb_printf(reply, "]}");
}

int baidu_handle(const char *action, const char *body, int local, jb_t *reply, char *message, size_t capacity)
{
    char owner[34] = "";
    field(body, "session", owner, sizeof(owner));
    const char *failure = NULL;
    pthread_mutex_lock(&lock);
    long long now = now_ms();
    if (!busy && session.owner[0] && now - session.last_seen >
        (session.phase == CONNECTED ? SESSION_MS : QR_MS)) memset(&session, 0, sizeof(session));
    if (stopping) failure = "baidu_busy";
    else if (!strcmp(action, "start")) {
        int account = json_bool(body, "account", 0);
        char key[128] = "", secret[256] = "";
        if (busy || (session.owner[0] && strcmp(owner, session.owner))) failure = "baidu_busy";
        else if (account && !local) failure = "baidu_oauth_local";
        else if (account && (!oauth_field(body, "key", key, sizeof(key)) ||
                             !oauth_field(body, "secret", secret, sizeof(secret)))) failure = "baidu_oauth_client";
        else {
            memset(&session, 0, sizeof(session));
            random_id(session.owner);
            session.last_seen = now;
            session.account_mode = account;
            if (account) {
                memcpy(session.oauth_key, key, strlen(key) + 1);
                memcpy(session.oauth_secret, secret, strlen(secret) + 1);
            }
            if (launch(START)) jb_printf(reply, "{\"ok\":true,\"session\":\"%s\",\"busy\":true}", session.owner);
            else {
                memset(&session, 0, sizeof(session));
                failure = "baidu_busy";
            }
        }
        memset(secret, 0, sizeof(secret));
    } else if (!session.owner[0] || strcmp(owner, session.owner)) {
        failure = "baidu_login";
    } else if (!strcmp(action, "status")) {
        if (!busy && (session.phase == WAITING || session.phase == SCANNED)) {
            if (now >= session.deadline) {
                session.phase = EXPIRED;
                session.image[0] = session.sign[0] = 0;
                memset(session.passport_cookie, 0, sizeof(session.passport_cookie));
                memset(session.oauth_secret, 0, sizeof(session.oauth_secret));
                memset(session.oauth_code, 0, sizeof(session.oauth_code));
            } else if (now >= session.next_poll) launch(POLL);
        }
        if (!busy && session.account_mode && session.phase == CONNECTED && now >= session.oauth_expiry) {
            memset(session.oauth_token, 0, sizeof(session.oauth_token));
            session.phase = EXPIRED;
        }
        reply_state(reply);
    } else if (busy) {
        failure = "baidu_busy";
    } else if (!strcmp(action, "close")) {
        memset(&session, 0, sizeof(session));
        jb_printf(reply, "{\"ok\":true}");
    } else if (session.phase != CONNECTED || (session.account_mode && now >= session.oauth_expiry)) {
        failure = "baidu_login";
    } else if (!strcmp(action, "list")) {
        char pin[16] = "", id[24] = "";
        field(body, "code", pin, sizeof(pin));
        field(body, "id", id, sizeof(id));
        long long page = json_num(body, "page", 1);
        int has_url = json_get(body, "url") != NULL;
        if (page < 1 || page > 1000) failure = "baidu_select";
        else if (session.account_mode && has_url) failure = "baidu_select";
        else if (has_url) {
            char share[129], code[5];
            if (!field(body, "url", session.url, sizeof(session.url)) ||
                !share_ref(session.url, pin, share, code)) failure = "baidu_link_invalid";
            else {
                memcpy(session.share, share, strlen(share) + 1);
                memcpy(session.code, code, strlen(code) + 1);
                session.parent[0] = 0;
                session.share_id[0] = session.uk[0] = 0;
                memset(session.share_key, 0, sizeof(session.share_key));
            }
        } else if (!session.account_mode && !session.share[0]) failure = "baidu_select";
        else if (!strcmp(id, "root")) session.parent[0] = 0;
        else if (id[0]) {
            const entry_t *entry = find(id);
            if (!entry || !entry->directory) failure = "baidu_select";
            else snprintf(session.parent, sizeof(session.parent), "%s", entry->path);
        }
        if (!failure) {
            session.page = (int)page;
            session.added = 0;
            if (launch(LIST)) reply_state(reply);
            else failure = "baidu_busy";
        }
    } else if (!strcmp(action, "add")) {
        long long connections = json_num(body, "connections", 4);
        if (!field(body, "id", session.file_id, sizeof(session.file_id)) ||
            !field(body, "dir", session.dir, sizeof(session.dir)) || !find(session.file_id)) failure = "baidu_select";
        else {
            session.connections = connections > 0 && connections <= DL_MAX_CONNS ? (int)connections : 4;
            session.added = 0;
            if (launch(ADD)) reply_state(reply);
            else failure = "baidu_busy";
        }
    } else failure = "baidu_provider";
    if (failure) snprintf(message, capacity, "%s", failure);
    pthread_mutex_unlock(&lock);
    return !failure;
}

void baidu_stop(void)
{
    pthread_mutex_lock(&lock);
    stopping = 1;
    if (!busy) memset(&session, 0, sizeof(session));
    pthread_mutex_unlock(&lock);
}
