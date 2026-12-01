"""Command output larger than the SSH window must not deadlock; nft output per table."""
import json
import socket

import pytest

from vigilance.discovery.exposure import parse_exposure
from vigilance.discovery.ssh import _drain


class Chan:
    """Fake paramiko channel: the command only finishes once its output has been read."""

    def __init__(self, data: bytes, err: bytes = b"", window: int = 65536, never_ends=False):
        self.data, self.err, self.window, self.never_ends = data, err, window, never_ends
        self.closed = False

    def recv_ready(self):
        return bool(self.data)

    def recv(self, n):
        chunk, self.data = self.data[:n], self.data[n:]
        return chunk

    def recv_stderr_ready(self):
        return bool(self.err)

    def recv_stderr(self, n):
        chunk, self.err = self.err[:n], self.err[n:]
        return chunk

    def exit_status_ready(self):
        # like a real command: blocked while more than one window of output is unread
        return not self.never_ends and len(self.data) <= self.window

    def recv_exit_status(self):
        return 0

    def close(self):
        self.closed = True


def test_large_output_is_read_while_running():
    big = b"x" * (6 * 1024 * 1024)
    code, out, err = _drain(Chan(big, b"warn"), timeout=None)
    assert code == 0 and len(out) == len(big) and err == b"warn"


def test_deadline():
    c = Chan(b"", never_ends=True)
    with pytest.raises(socket.timeout):
        _drain(c, timeout=0.1)
    assert c.closed


def test_nft_lines_per_table_are_merged():
    t1 = {"nftables": [{"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter",
                                   "hook": "input", "policy": "drop"}}]}
    t2 = {"nftables": [{"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER"}}]}
    e = parse_exposure("@uid 0\n@nftok\n@nft " + json.dumps(t1) + "\n@nft " + json.dumps(t2) + "\n")
    assert sorted(c["name"] for c in e["guestfw"]["chains"]) == ["DOCKER-USER", "input"]
    empty = parse_exposure("@uid 0\n@nftok\n")
    assert empty["guestfw"] == {"chains": [], "docker_published": [], "docker": False}
    assert parse_exposure("@uid 0\n")["guestfw"] is None
