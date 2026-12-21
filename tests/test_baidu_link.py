import io
import json
import sys
import unittest
from pathlib import Path
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from baidu_link import BaiduRedirects, LinkError, get_file_link


class Response(io.BytesIO):
    def __init__(self, body=b"A", url="", status=206, content_range="bytes 0-0/27"):
        super().__init__(body)
        self.url = url
        self.status = status
        self.headers = {"Content-Range": content_range}

    def geturl(self):
        return self.url


class BaiduLinkTests(unittest.TestCase):
    token = "private-account-token"

    def resolve(self, url, file_id=12, content_range="bytes 0-0/27"):
        responses = iter([
            Response(json.dumps({"errno": 0, "list": [{
                "fs_id": file_id, "size": 27,
                "dlink": "https://pcs.baidu.com/file?sign=One%2fTwo",
            }]}).encode()),
            Response(url=url),
            Response(content_range=content_range),
        ])
        requests = self.requests = []

        class Opener:
            def open(self, request, timeout):
                requests.append(request)
                return next(responses)

        return get_file_link(12, self.token, Opener())

    def test_probes_returned_file_without_account_credentials(self):
        url = "https://cdn.baidupcs.com/file/a?sign=short-lived"
        self.assertEqual(self.resolve(url), url)
        _, original, portable = self.requests
        for req in self.requests:
            self.assertEqual(req.get_header("User-agent"), "netdisk")
        self.assertIn("sign=One%2fTwo&access_token=", original.full_url)
        self.assertEqual(portable.full_url, url)
        self.assertEqual(portable.get_header("Range"), "bytes=0-0")
        self.assertNotIn(self.token, str(portable.header_items()))

    def test_rejects_a_shared_account_token(self):
        with self.assertRaisesRegex(LinkError, "portable file link"):
            self.resolve("https://cdn.baidupcs.com/file/a?access_token=secret")
        self.assertEqual(len(self.requests), 2)

    def test_rejects_wrong_file_or_range(self):
        with self.assertRaises(LinkError):
            self.resolve("https://cdn.baidupcs.com/file/a", file_id=13)
        with self.assertRaises(LinkError):
            self.resolve("https://cdn.baidupcs.com/file/a", content_range="bytes 0-0/28")

    def test_rejects_untrusted_or_plain_http_redirects(self):
        policy = BaiduRedirects()
        for url in ("https://baidupcs.com.example.net/file", "http://cdn.baidupcs.com/file"):
            with self.assertRaises(LinkError):
                policy.redirect_request(Request("https://pan.baidu.com/file"), None, 302, "", {}, url)


if __name__ == "__main__":
    unittest.main()
