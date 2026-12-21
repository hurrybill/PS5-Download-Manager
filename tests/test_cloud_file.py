import io
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from cloud_file import FileServer, file_range, stage_quark


class CloudFileTests(unittest.TestCase):
    def test_one_authorised_file_supports_resume(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "cloud file.rar"
            path.write_bytes(b"ABCDEFG")
            with path.open("rb") as file:
                with FileServer(("127.0.0.1", 0), file.fileno(), path.name, "127.0.0.1", 60) as server:
                    worker = Thread(target=server.serve_forever)
                    worker.start()
                    origin = f"http://127.0.0.1:{server.server_port}"
                    try:
                        self.assertFalse(server.verify_request(None, ("192.168.10.55", 1234)))
                        with self.assertRaises(HTTPError) as denied:
                            urlopen(origin + "/file?ticket=wrong", timeout=2)
                        self.assertEqual(denied.exception.code, 404)
                        request = Request(origin + server.route, headers={"Range": "bytes=3-5"})
                        with urlopen(request, timeout=2) as response:
                            self.assertEqual(response.status, 206)
                            self.assertEqual(response.headers["Content-Range"], "bytes 3-5/7")
                            self.assertEqual(response.headers["Content-Disposition"], "attachment; filename*=UTF-8''cloud%20file.rar")
                            self.assertEqual(response.read(), b"DEF")
                        path.write_bytes(b"changed file")
                        with self.assertRaises(HTTPError) as changed:
                            urlopen(request, timeout=2)
                        self.assertEqual(changed.exception.code, 410)
                    finally:
                        server.closing.set()
                        server.shutdown()
                        worker.join()

    def test_invalid_and_large_ranges(self):
        self.assertEqual(file_range("bytes=99-100", 5), (416, 0, 0))
        self.assertEqual(file_range("bytes=0-4,10-", 15), (416, 0, 0))
        self.assertEqual(file_range("bytes=4294967296-", 4294967300), (206, 4294967296, 4294967300))

    def test_quark_uses_official_cli_and_stages_only_one_file(self):
        def fake_cli(command, *, check):
            self.assertTrue(check)
            self.assertEqual(command[:6], ["node", "/official/quark-drive.cjs", "download", "--fid", "fid-1", "--output-dir"])
            (Path(command[6]) / "sample.zip").write_bytes(b"fixture")

        with TemporaryDirectory() as directory, patch("cloud_file.subprocess.run", side_effect=fake_cli), patch("sys.stderr", new=io.StringIO()):
            file = stage_quark(Path("/official/quark-drive.cjs"), "fid-1", Path(directory))
            self.assertEqual(file.read_bytes(), b"fixture")


if __name__ == "__main__":
    unittest.main()
