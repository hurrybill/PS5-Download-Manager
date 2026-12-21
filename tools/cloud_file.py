#!/usr/bin/env python3
"""Serve one authorised cloud file to one PS5 using a temporary LAN URL."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote


LAN_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def lan_address(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("use a private IPv4 address") from error
    if not any(address in network for network in LAN_NETWORKS):
        raise argparse.ArgumentTypeError("use a private IPv4 address")
    return str(address)


def file_range(header, size):
    if not header:
        return 200, 0, size
    match = re.fullmatch(r"bytes=(\d{1,20})-(\d{0,20})", header)
    if not match:
        return 416, 0, 0
    start = int(match[1])
    end = min(int(match[2]) + 1, size) if match[2] else size
    return (206, start, end) if start < end else (416, 0, 0)


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class FileServer(ThreadingHTTPServer):
    def __init__(self, address, fd, name, peer, seconds):
        self.file_fd, self.name, self.peer = fd, name, peer
        self.identity = identity(os.fstat(fd))
        self.size = self.identity[2]
        self.etag = '"' + "-".join(f"{item:x}" for item in self.identity) + '"'
        self.route = "/file?ticket=" + secrets.token_hex(32)
        self.deadline = time.monotonic() + seconds
        self.closing = threading.Event()
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(address, FileRequest)

    def verify_request(self, request, address):
        return address[0] == self.peer and time.monotonic() < self.deadline

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(20)
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class FileRequest(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # The request line contains the ticket.
        pass

    def do_GET(self):
        self.send_file(True)

    def do_HEAD(self):
        self.send_file(False)

    def send_file(self, with_body):
        server = self.server
        if not secrets.compare_digest(self.path.encode("utf-8"), server.route.encode("ascii")):
            self.send_error(404)
            return
        if time.monotonic() >= server.deadline or identity(os.fstat(server.file_fd)) != server.identity:
            self.send_error(410)
            return
        status, start, end = file_range(self.headers.get("Range", ""), server.size)
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(end - start))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", server.etag)
        self.send_header("Cache-Control", "no-store")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end - 1}/{server.size}")
        elif status == 416:
            self.send_header("Content-Range", f"bytes */{server.size}")
        if status != 416:
            self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(server.name, safe=""))
        self.end_headers()
        while with_body and start < end:
            if server.closing.is_set() or time.monotonic() >= server.deadline or identity(os.fstat(server.file_fd)) != server.identity:
                break
            data = os.pread(server.file_fd, min(256 * 1024, end - start), start)
            if not data:
                break
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                break
            start += len(data)


def stage_quark(cli, fid, parent):
    stage = Path(tempfile.mkdtemp(prefix="psdm-quark-", dir=parent))
    print(f"Quark staging folder: {stage}", file=sys.stderr)
    # OAuth is managed by the already authorised official CLI. No secrets are passed on the command line.
    subprocess.run(["node", str(cli), "download", "--fid", fid, "--output-dir", str(stage)], check=True)
    files = list(stage.iterdir())
    if len(files) != 1 or not files[0].is_file() or files[0].is_symlink():
        raise ValueError("the Quark CLI did not produce one regular file")
    return files[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path, help="file already downloaded with an authorised client")
    parser.add_argument("--quark-cli", type=Path, help="path to the authorised official quark-drive.cjs")
    parser.add_argument("--quark-fid", help="file ID in your own Quark drive")
    parser.add_argument("--staging-dir", type=Path, help="existing staging folder, which can be a mounted NAS")
    parser.add_argument("--bind", required=True, type=lan_address, help="LAN IPv4 address of the computer serving the file")
    parser.add_argument("--ps5-ip", required=True, type=lan_address)
    parser.add_argument("--port", type=int, default=8175)
    parser.add_argument("--hours", type=int, default=24)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 1 <= args.hours <= 72:
        parser.error("use a valid port and a ticket lifetime of 1–72 hours")
    quark = args.quark_cli or args.quark_fid or args.staging_dir
    if args.file and quark or not args.file and not (
        args.quark_cli and args.quark_fid and args.staging_dir and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", args.quark_fid)
    ):
        parser.error("supply one local file, or all three of --quark-cli, --quark-fid and --staging-dir")
    try:
        path = args.file or stage_quark(args.quark_cli.resolve(strict=True), args.quark_fid, args.staging_dir.resolve(strict=True))
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("choose a regular file")
            with FileServer((args.bind, args.port), fd, path.name, args.ps5_ip, args.hours * 3600) as server:
                print(f"http://{args.bind}:{server.server_port}{server.route}", flush=True)
                timer = threading.Timer(args.hours * 3600, server.shutdown)
                timer.daemon = True
                timer.start()
                try:
                    server.serve_forever()
                finally:
                    server.closing.set()
                    timer.cancel()
        finally:
            os.close(fd)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Cloud file bridge failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
