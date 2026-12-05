"""Unit test pengambilan header HTTP lewat server lokal.

Server http.server dijalankan di thread pada 127.0.0.1 dengan port
acak, jadi tidak butuh internet dan tidak menyentuh situs sungguhan.

Jalankan: python3 -m unittest discover -s tests
"""

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cekheader.ambil import GagalAmbil, ambil_header, normalisasi_url

HEADER_LENGKAP = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Set-Cookie", "sesi=abc; Secure; HttpOnly; SameSite=Lax"),
    ("Set-Cookie", "iklan=x; HttpOnly; SameSite=None"),
]

HEADER_SEBAGIAN = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
]


class _Handler(BaseHTTPRequestHandler):
    def _kirim(self, status, header):
        self.send_response(status)
        for nama, nilai in header:
            self.send_header(nama, nilai)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self):
        if self.path == "/lengkap":
            self._kirim(200, HEADER_LENGKAP)
        elif self.path == "/sebagian":
            self._kirim(200, HEADER_SEBAGIAN)
        elif self.path == "/tidak-ada":
            self._kirim(404, HEADER_LENGKAP)
        else:
            self._kirim(404, [])

    def log_message(self, format, *args):  # diamkan log server
        pass


class TestAmbil(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _url(self, jalur):
        return f"http://127.0.0.1:{self.port}{jalur}"

    def test_header_lengkap(self):
        jawaban = ambil_header(self._url("/lengkap"))
        self.assertEqual(jawaban["status"], 200)
        self.assertEqual(jawaban["header"]["x-frame-options"], "DENY")
        self.assertEqual(jawaban["header"]["content-security-policy"],
                         "default-src 'self'")
        # Dua Set-Cookie harus terbaca semua (dict header hanya simpan satu).
        self.assertEqual(len(jawaban["set_cookie"]), 2)
        self.assertTrue(any("sesi=abc" in c for c in jawaban["set_cookie"]))
        self.assertTrue(any("iklan=x" in c for c in jawaban["set_cookie"]))

    def test_header_sebagian(self):
        jawaban = ambil_header(self._url("/sebagian"))
        self.assertEqual(jawaban["status"], 200)
        self.assertEqual(jawaban["header"]["x-frame-options"], "SAMEORIGIN")
        self.assertNotIn("strict-transport-security", jawaban["header"])
        self.assertEqual(jawaban["set_cookie"], [])

    def test_http_error_404_tetap_kembalikan_header(self):
        jawaban = ambil_header(self._url("/tidak-ada"))
        self.assertEqual(jawaban["status"], 404)
        self.assertEqual(jawaban["header"]["x-frame-options"], "DENY")

    def test_situs_tak_ada_gagal_ambil(self):
        with self.assertRaises(GagalAmbil):
            ambil_header("http://127.0.0.1:1/")  # port 1: pasti ditolak

    def test_url_tanpa_skema_jadi_https(self):
        self.assertEqual(normalisasi_url("contoh.id"),
                         "https://contoh.id")
        self.assertEqual(normalisasi_url("  contoh.id  "),
                         "https://contoh.id")
        self.assertEqual(normalisasi_url("http://contoh.id"),
                         "http://contoh.id")
        self.assertEqual(normalisasi_url("https://contoh.id"),
                         "https://contoh.id")


if __name__ == "__main__":
    unittest.main()
