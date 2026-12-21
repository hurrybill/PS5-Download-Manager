#!/usr/bin/env python3
"""Get a temporary Baidu Drive file URL that works without an account token."""

import argparse
import getpass
import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


API = "https://pan.baidu.com/rest/2.0/xpan/multimedia"
AGENT = "netdisk"
ACCOUNT_PARAMS = {"access_token", "refresh_token", "bduss", "stoken"}


class LinkError(Exception):
    """A safe diagnostic that contains no URLs or credentials."""


def trusted_url(url):
    parts = urlsplit(url)
    host = parts.hostname or ""
    return (parts.scheme == "https" and parts.port in (None, 443)
            and not (parts.username or parts.password or parts.fragment)
            and any(host == domain or host.endswith("." + domain)
                    for domain in ("baidu.com", "baidupcs.com")))


def account_params(url):
    return {key.lower() for key, _ in parse_qsl(urlsplit(url).query)} & ACCOUNT_PARAMS


class BaiduRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not trusted_url(newurl):
            raise LinkError("Baidu returned an unexpected redirect host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_file_link(fs_id, token, opener):
    params = urlencode({
        "method": "filemetas", "fsids": json.dumps([fs_id]),
        "dlink": 1, "access_token": token,
    })
    with opener.open(Request(API + "?" + params, headers={"User-Agent": AGENT}), timeout=15) as response:
        record = json.loads(response.read(128 * 1024))
    items = record.get("list") if isinstance(record, dict) else None
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise LinkError("Baidu did not return file metadata. Check the file ID and account authorisation.")
    file = items[0]
    dlink = file.get("dlink")
    size = file.get("size")
    if (record.get("errno") != 0 or str(file.get("fs_id")) != str(fs_id) or file.get("isdir")
            or not isinstance(size, int) or size < 1 or not isinstance(dlink, str)
            or not trusted_url(dlink)):
        raise LinkError("Baidu did not return an authorised download link for this file.")

    parts = urlsplit(dlink)
    if account_params(dlink):
        raise LinkError("Baidu returned a file endpoint containing account credentials.")
    query = (parts.query + "&" if parts.query else "") + urlencode({"access_token": token})
    request_url = urlunsplit(parts._replace(query=query))
    headers = {"User-Agent": AGENT, "Range": "bytes=0-0", "Accept-Encoding": "identity"}
    with opener.open(Request(request_url, headers=headers), timeout=20) as response:
        temporary = response.geturl()
    if (not trusted_url(temporary) or account_params(temporary)
            or token in temporary or quote(token, safe="") in temporary or len(temporary) >= 4096):
        raise LinkError("This file endpoint still needs the account token. Baidu did not supply a portable file link.")
    # A separate request proves that the console will not need any of the account credentials.
    with opener.open(Request(temporary, headers=headers), timeout=20) as response:
        if (response.status != 206 or response.headers.get("Content-Range") != f"bytes 0-0/{size}"
                or len(response.read(2)) != 1):
            raise LinkError("The temporary link did not serve the expected file range.")
    return temporary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fs_id", type=int, help="single file ID from the authorised account")
    args = parser.parse_args()
    if not 0 < args.fs_id <= 2**64 - 1:
        parser.error("invalid file ID")
    token = os.environ.get("BAIDU_ACCESS_TOKEN") or getpass.getpass("Baidu OAuth access token: ")
    if not token or any(char.isspace() for char in token):
        parser.error("missing or invalid access token")
    try:
        print(get_file_link(args.fs_id, token, build_opener(BaiduRedirects())))
    except LinkError as err:
        print(str(err), file=sys.stderr)
        return 1
    except HTTPError as err:
        print(f"Baidu returned HTTP {err.code}. Check your authorisation or retry later.", file=sys.stderr)
        return 1
    except (URLError, OSError, ValueError):
        print("Unable to contact Baidu or read the response.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
