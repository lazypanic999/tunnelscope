"""The receiver's startup line brackets IPv6 hosts so scripts can split off the port."""

import contextlib
import io
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tunnelscope_core.network import receive
from tunnelscope_core.reports import format_endpoint, receiver_endpoint


class FormatEndpointTests(unittest.TestCase):
    def test_ipv4_and_names_are_unbracketed(self):
        self.assertEqual(format_endpoint("127.0.0.1", 9471), "127.0.0.1:9471")
        self.assertEqual(format_endpoint("B_IP", 9471), "B_IP:9471")

    def test_ipv6_is_bracketed(self):
        self.assertEqual(format_endpoint("::1", 9471), "[::1]:9471")
        self.assertEqual(format_endpoint("fe80::1%eth0", 0), "[fe80::1%eth0]:0")

    def test_receiver_endpoint_rejects_malformed_records(self):
        self.assertEqual(receiver_endpoint({"bind_ipv6": "fd00::2", "port": 9471}), "[fd00::2]:9471")
        self.assertEqual(receiver_endpoint({"bind_ipv4": "198.51.100.2", "port": 9471}), "198.51.100.2:9471")
        for bad in (None, [], {}, {"bind_ipv4": "", "port": 9471}, {"bind_ipv4": "10.0.0.1", "port": True},
                    {"bind_ipv4": "10.0.0.1", "port": "9471"}, {"bind_ipv4": 7, "port": 9471}):
            with self.subTest(bad=bad):
                self.assertIsNone(receiver_endpoint(bad))


class ListeningLineTests(unittest.TestCase):
    def _first_line(self, family, sockname, bind_host):
        mock_sock = MagicMock()
        mock_sock.family = family
        mock_sock.getsockname.return_value = sockname
        mock_sock.recvfrom.side_effect = socket.timeout
        mock_sock.__enter__.return_value = mock_sock
        mock_sock.__exit__.return_value = None
        out = io.StringIO()
        with patch("socket.socket", return_value=mock_sock), \
                patch("socket.getaddrinfo", return_value=[(family, socket.SOCK_DGRAM, 0, "", (bind_host, 9471))]), \
                contextlib.redirect_stdout(out):
            receive(bind_host, 9471, 1, 1, family="ipv6" if family == socket.AF_INET6 else "ipv4")
        return out.getvalue().splitlines()[0]

    def test_ipv4_line_is_unchanged(self):
        line = self._first_line(socket.AF_INET, ("127.0.0.1", 9471), "127.0.0.1")
        self.assertEqual(line, "Listening on 127.0.0.1:9471")

    def test_ipv6_line_is_bracketed_and_port_still_splits(self):
        line = self._first_line(socket.AF_INET6, ("fe80::1", 9471, 0, 7), "fe80::1")
        self.assertEqual(line, "Listening on [fe80::1]:9471")
        self.assertEqual(line.rsplit(":", 1)[1], "9471")


if __name__ == "__main__":
    unittest.main()
