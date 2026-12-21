#include "baidu.h"
#include "dl.h"
#include "fs.h"
#include "util.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PASSPORT "https://passport.baidu.com/"
#define DRIVE "https://pan.baidu.com/"
#define OPENAPI "https://openapi.baidu.com/oauth/2.0/"
#define FILE_URL "https://d.pcs.baidu.com/file?ticket=private"
#define ACCOUNT_URL "https://d.pcs.baidu.com/file?method=download&fsid=55"
#define LOGIN_BODY "{\"session\":\"%s\"}"
#define NETDISK_TOKEN "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define WEB_LOGIN_COOKIE "BAIDUID=device; BDUSS=netdisk-cookie; STOKEN=" NETDISK_TOKEN

static _Atomic int checks, failures;
static int polls, queued, needs_verification, wrong_range = 1, wrong_size, oauth_polls, legacy_cookie, expired;
static long long clock_ms = 10000;
static char owner[34];
static struct http_conn { const char *body; size_t size, at; } connection;

#define CHECK(a) do { ++checks; if (!(a)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #a); } } while (0)

long long now_ms(void) { return clock_ms; }
void log_line(const char *fmt, ...) { (void)fmt; }
int fs_name_ok(const char *name) { return name[0] && !strchr(name, '/'); }
int thread_start(pthread_t *thread, void *(*fn)(void *), void *arg, const char *name)
{
    (void)name;
    return pthread_create(thread, NULL, fn, arg) == 0;
}

static http_conn_t *fixture(const char *body)
{
    connection = (struct http_conn){ body, strlen(body), 0 };
    return &connection;
}

http_conn_t *http_baidu_request(const char *url, const char *form, const char *cookie, const char *referer, int *status,
                               void (*header)(void *, const char *, size_t), void *context)
{
    *status = 200;
    if (strstr(url, OPENAPI "device/code?") == url) {
        CHECK(strstr(url, "client_id=test-app") && !strstr(url, "test-secret") && !cookie);
        return fixture("{\"device_code\":\"device-test\",\"user_code\":\"TEST-123\",\"interval\":5,\"expires_in\":300}");
    }
    if (strstr(url, OPENAPI "token?") == url) {
        CHECK(strstr(url, "client_secret=test-secret") && strstr(url, "code=device-test") && !cookie);
        if (++oauth_polls == 1) {
            *status = 400;
            return fixture("{\"error\":\"authorization_pending\"}");
        }
        return fixture("{\"access_token\":\"oauth-private\",\"expires_in\":3600}");
    }
    if (strstr(url, DRIVE "rest/2.0/xpan/file?") == url) {
        CHECK(strstr(url, "access_token=oauth-private") && strstr(url, "dir=%2F") && !cookie);
        return fixture("{\"errno\":0,\"list\":[{\"fs_id\":55,\"server_filename\":\"game.part01.rar\","
            "\"size\":60000000000,\"isdir\":0}]}");
    }
    if (strstr(url, DRIVE "rest/2.0/xpan/multimedia?") == url) {
        CHECK(strstr(url, "fsids=%5B55%5D") && strstr(url, "access_token=oauth-private") && !cookie);
        return fixture("{\"errno\":0,\"list\":[{\"fs_id\":55,\"size\":60000000000,\"dlink\":\"" ACCOUNT_URL "\"}]}");
    }
    if (strstr(url, PASSPORT "v2/api/getqrcode?") == url) {
        const char response[] = "Set-Cookie: BAIDUID=device; Domain=.baidu.com; Path=/\r\n";
        header(context, response, sizeof(response) - 1);
        return fixture("psdmQR({\"sign\":\"scan-secret\",\"imgurl\":\"passport.baidu.com/qr\"})");
    }
    if (strstr(url, PASSPORT "qr") == url) return fixture("\211PNG\r\n\032\n");
    if (strstr(url, PASSPORT "channel/unicast?") == url) {
        CHECK(strstr(url, "channel_id=scan-secret") && cookie && !strcmp(cookie, "BAIDUID=device"));
        return fixture(++polls == 1 ? "{\"channel_v\":\"{\\\"status\\\":1}\"}" :
            "{\"channel_v\":{\"status\":0,\"v\":\"exchange-code\"}}");
    }
    if (strstr(url, PASSPORT "v3/login/main/qrbdusslogin?") == url) {
        CHECK(strstr(url, "&bduss=exchange-code") && !strstr(url, "&v=exchange-code") &&
              strstr(url, "loginVersion=v4&qrcode=1") && cookie && !strcmp(cookie, "BAIDUID=device"));
        const char response[] = "Set-Cookie: BAIDUID=device; Domain=.baidu.com; Path=/\r\n"
            "Set-Cookie: BDUSS=private-cookie; Domain=baidu.com; Path=/\r\n"
            "Set-Cookie: STOKEN=passport-only; Path=/\r\n";
        header(context, response, sizeof(response) - 1);
        if (legacy_cookie) { *status = 302; return fixture(""); }
        return fixture("psdmQR({'session':'{&quot;bduss&quot; : &quot;netdisk-cookie&quot;,'"
                       "'service':'netdisk#" NETDISK_TOKEN "'})");
    }
    CHECK(cookie && strstr(cookie, legacy_cookie ? "BAIDUID=device; BDUSS=private-cookie" : WEB_LOGIN_COOKIE));
    if (strstr(url, DRIVE "api/loginStatus?") == url) {
        CHECK(!referer && !strstr(cookie, "BDCLND="));
        return fixture(legacy_cookie ? "{\"errno\":0,\"login_info\":{\"uk\":1}}" : "{\"errno\":-6}");
    }
    if (strstr(url, DRIVE "api/user/getinfo?") == url) {
        CHECK(!legacy_cookie && !referer && !strstr(cookie, "BDCLND="));
        return fixture("{\"errno\":0,\"records\":[{\"uk\":\"12345\"}]}");
    }
    if (strstr(url, DRIVE "share/verify?") == url) {
        CHECK(strstr(url, "surl=example&") && !strstr(cookie, "BDCLND=") &&
              referer && !strcmp(referer, DRIVE "share/init?surl=example"));
        if (!strstr(form, "pwd=abcd")) return fixture("{\"errno\":-130}");
        return fixture("{\"errno\":0,\"randsk\":\"share%2Bsecret\"}");
    }
    if (!strcmp(url, DRIVE "s/1example") || !strcmp(url, DRIVE "s/1public")) {
        CHECK(referer && !strcmp(referer, url) && !form);
        if (!strcmp(url, DRIVE "s/1public")) {
            CHECK(!strstr(cookie, "BDCLND="));
            return fixture("<script>data={&quot;shareid&quot;:45,&quot;share_uk&quot;:8};</script>");
        }
        CHECK(strstr(cookie, "; BDCLND=share%2Bsecret"));
        return fixture("<script>data={\"shareid\":42,\"share_uk\":\"7\"};</script>");
    }
    if (strstr(url, DRIVE "share/list?") == url) {
        CHECK(!form && referer && strstr(url, "page=1&num=50"));
        if (strstr(url, "shareid=45")) {
            CHECK(strstr(url, "uk=8&") && !strstr(cookie, "BDCLND="));
            return fixture("{\"errno\":0,\"list\":[]}");
        }
        CHECK(strstr(url, "uk=7&shareid=42&") && strstr(cookie, "; BDCLND=share%2Bsecret"));
        if (strstr(url, "dir=%2FPackages")) return fixture(
            "{\"errno\":0,\"list\":[{\"fs_id\":9007199254740993,\"server_filename\":\"game.part01.rar\","
            "\"size\":\"60000000000\",\"isdir\":\"0\"}]}");
        CHECK(strstr(url, "root=1&dir=%2F"));
        return fixture("{\"errno\":0,\"list\":[{\"fs_id\":9,\"server_filename\":\"Packages\",\"path\":\"/Packages\",\"isdir\":\"1\"}]}");
    }
    CHECK(referer && !strcmp(referer, DRIVE "s/1example") && strstr(cookie, "; BDCLND=share%2Bsecret"));
    if (strstr(url, DRIVE "share/tplconfig?") == url) {
        CHECK(strstr(url, "surl=1example&"));
        if (expired) return fixture("{\"errno\":-6}");
        return fixture("{\"errno\":0,\"data\":{\"sign\":\"sig+\",\"timestamp\":123}}");
    }
    CHECK(strstr(url, DRIVE "api/sharedownload?") == url && strstr(url, "sign=sig%2B"));
    CHECK(form && strstr(form, "fid_list=%5B9007199254740993%5D") && strstr(form, "primaryid=42") &&
          strstr(form, "type=dlink") && strstr(form, "share%2Bsecret") && !strstr(form, "%252B"));
    if (needs_verification) return fixture("{\"errno\":9019,\"errmsg\":\"need verify\"}");
    if (wrong_size) return fixture("{\"errno\":0,\"list\":[{\"fs_id\":9007199254740993,\"size\":1,\"dlink\":\"" FILE_URL "\"}]}");
    return fixture("{\"errno\":0,\"list\":[{\"fs_id\":9007199254740993,\"dlink\":\"" FILE_URL "\"}]}");
}
int http_header(const char *headers, size_t len, const char *name, char *out, size_t n)
{
    (void)headers; (void)len; (void)name; (void)out; (void)n;
    return 0;
}
int http_cloud_opts(http_source_t source, const char *url, http_opts_t *out)
{
    CHECK(source == HTTP_BAIDU && !strcmp(url, FILE_URL));
    memset(out, 0, sizeof(*out));
    return 1;
}
http_conn_t *http_get(const char *url, long long start, long long end, int insecure, const http_opts_t *opts,
                      const char *site, http_info_t *info, char *final_url, size_t final_n)
{
    (void)site; (void)final_url; (void)final_n;
    CHECK(!strcmp(url, FILE_URL) && start == 0 && end == 0 && !insecure && !opts->cookie[0]);
    *info = (http_info_t){ .status = 206, .range_start = 0, .range_end = 0,
                           .range_total = wrong_range ? 10 : 60000000000LL };
    return fixture("a");
}
int http_read(http_conn_t *c, void *buf, size_t n)
{
    size_t k = c->size - c->at;
    if (n < k) k = n;
    memcpy(buf, c->body + c->at, k);
    c->at += k;
    return (int)k;
}
void http_close(http_conn_t *c) { (void)c; }
int http_baidu_ticket(const char *url, const char *token, char *out, size_t capacity)
{
    CHECK(!strcmp(url, ACCOUNT_URL) && !strcmp(token, "oauth-private"));
    snprintf(out, capacity, "%s", FILE_URL);
    return 1;
}
int dl_add_cloud(http_source_t source, const char *url, const char *dir, const char *name, int conns,
                 long long listed_size, char *err, size_t errn)
{
    (void)err; (void)errn;
    CHECK(listed_size == 60000000000LL && source == HTTP_BAIDU && !strcmp(url, FILE_URL) && !strcmp(dir, "/data/downloads") &&
          !strcmp(name, "game.part01.rar") && conns == 4);
    ++queued;
    return 123;
}

static int action(const char *verb, jb_t *reply, const char *fmt, ...)
{
    char body[512], err[192];
    va_list args;
    va_start(args, fmt);
    vsnprintf(body, sizeof(body), fmt, args);
    va_end(args);
    jb_free(reply);
    jb_init(reply);
    int ok = baidu_handle(verb, body, 1, reply, err, sizeof(err));
    if (!ok) jb_printf(reply, "%s", err);
    return ok;
}

static void status(jb_t *response)
{
    for (int i = 0; i < 250; ++i) {
        CHECK(action("status", response, LOGIN_BODY, owner));
        if (!json_bool(response->buf, "busy", 0)) return;
        usleep(1000);
    }
    CHECK(0);
}

int main(void)
{
    jb_t b;
    jb_init(&b);
    CHECK(action("start", &b, "{}") && json_str(b.buf, "session", owner, sizeof(owner)));
    CHECK(!action("status", &b, "{\"session\":\"unknown\"}"));
    status(&b);
    CHECK(strstr(b.buf, "data:image/png;base64,") && !strstr(b.buf, "scan-secret"));
    clock_ms += 4000;
    status(&b);
    CHECK(strstr(b.buf, "\"state\":\"scanned\""));
    clock_ms += 4000;
    status(&b);
    CHECK(strstr(b.buf, "\"state\":\"connected\"") && !strstr(b.buf, "netdisk-cookie") && !strstr(b.buf, NETDISK_TOKEN));
    CHECK(!action("list", &b, "{\"session\":\"%s\",\"url\":\"https://pan.baidu.com.evil/s/1example\"}", owner));
    CHECK(action("list", &b, "{\"session\":\"%s\",\"url\":\"https://pan.baidu.com/s/1example?pwd=oops\"}", owner));
    status(&b);
    CHECK(strstr(b.buf, "baidu_share_denied"));
    CHECK(action("list", &b, "{\"session\":\"%s\",\"url\":\"https://pan.baidu.com/s/1example?pwd=abcd\"}", owner));
    status(&b);
    CHECK(strstr(b.buf, "Packages") && !strstr(b.buf, "share%2Bsecret"));
    CHECK(action("list", &b, "{\"session\":\"%s\",\"id\":\"9\"}", owner));
    status(&b);
    CHECK(strstr(b.buf, "game.part01.rar") && strstr(b.buf, "\"9007199254740993\""));
    const char add[] = "{\"session\":\"%s\",\"id\":\"9007199254740993\",\"dir\":\"/data/downloads\"}";
    needs_verification = 1;
    CHECK(action("add", &b, add, owner));
    status(&b);
    CHECK(!queued && strstr(b.buf, "baidu_download_verification"));
    needs_verification = 0;
    CHECK(action("add", &b, add, owner));
    status(&b);
    CHECK(!queued && strstr(b.buf, "baidu_direct_unavailable"));
    wrong_range = 0;
    wrong_size = 1;
    CHECK(action("add", &b, add, owner));
    status(&b);
    CHECK(!queued && strstr(b.buf, "baidu_direct_unavailable"));
    wrong_size = 0;
    CHECK(action("add", &b, add, owner));
    status(&b);
    CHECK(queued == 1 && json_num(b.buf, "added", 0) == 123 && !strstr(b.buf, FILE_URL));
    CHECK(action("list", &b, "{\"session\":\"%s\",\"url\":\"https://pan.baidu.com/s/1public\"}", owner));
    status(&b);
    CHECK(strstr(b.buf, "\"items\":[]") && !strstr(b.buf, "baidu_share_failed"));
    CHECK(!action("add", &b, add, owner));
    CHECK(action("list", &b, "{\"session\":\"%s\",\"url\":\"https://pan.baidu.com/s/1example?pwd=abcd\"}", owner));
    status(&b);
    CHECK(action("list", &b, "{\"session\":\"%s\",\"id\":\"9\"}", owner));
    status(&b);
    expired = 1;
    CHECK(action("add", &b, add, owner));
    status(&b);
    CHECK(queued == 1 && strstr(b.buf, "\"state\":\"expired\"") && strstr(b.buf, "baidu_login"));
    CHECK(action("close", &b, LOGIN_BODY, owner));
    CHECK(!action("add", &b, add, owner));
    legacy_cookie = 1;
    CHECK(action("start", &b, "{}") && json_str(b.buf, "session", owner, sizeof(owner)));
    status(&b);
    clock_ms += 4000;
    status(&b);
    CHECK(strstr(b.buf, "\"state\":\"connected\"") && !strstr(b.buf, "private-cookie"));
    CHECK(action("close", &b, LOGIN_BODY, owner));
    const char auth[] = "{\"account\":true,\"key\":\"test-app\",\"secret\":\"test-secret\"}";
    char err[128];
    CHECK(!baidu_handle("start", auth, 0, &b, err, sizeof(err)) && !strcmp(err, "baidu_oauth_local"));
    CHECK(action("start", &b, "%s", auth) && json_str(b.buf, "session", owner, sizeof(owner)));
    status(&b);
    CHECK(strstr(b.buf, "TEST-123") && !strstr(b.buf, "device-test") && !strstr(b.buf, "test-secret"));
    clock_ms += 5000;
    status(&b);
    CHECK(strstr(b.buf, "\"state\":\"waiting\""));
    clock_ms += 5000;
    status(&b);
    CHECK(strstr(b.buf, "\"state\":\"connected\"") && !strstr(b.buf, "oauth-private"));
    CHECK(action("list", &b, LOGIN_BODY, owner));
    status(&b);
    CHECK(strstr(b.buf, "\"55\""));
    CHECK(action("add", &b, "{\"session\":\"%s\",\"id\":\"55\",\"dir\":\"/data/downloads\"}", owner));
    status(&b);
    CHECK(queued == 2 && json_num(b.buf, "added", 0) == 123 && !strstr(b.buf, FILE_URL));
    CHECK(action("close", &b, LOGIN_BODY, owner));
    jb_free(&b);
    printf("test_baidu_share: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
