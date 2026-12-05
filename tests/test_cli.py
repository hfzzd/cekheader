"""Unit test CLI end-to-end lewat subprocess (`python3 -m cekheader`).

Server lokal dipakai supaya tidak butuh internet. Exit code:
0 = semua pemeriksaan baik, 1 = ada yang lemah/tidak ada,
2 = gagal ambil atau argumen tidak valid.

Jalankan: python3 -m unittest discover -s tests
"""

import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HEADER_BAIK = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Set-Cookie", "sesi=abc; Secure; HttpOnly; SameSite=Lax"),
]

HEADER_LEMAH = [
    ("X-Content-Type-Options", "nosniff"),
]


class _Handler(BaseHTTPRequestHandler):
    def _kirim(self, header):
        self.send_response(200)
        for nama, nilai in header:
            self.send_header(nama, nilai)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self):
        if self.path == "/baik":
            self._kirim(HEADER_BAIK)
        else:
            self._kirim(HEADER_LEMAH)

    def log_message(self, format, *args):  # diamkan log server
        pass


class TestCLI(unittest.TestCase):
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

    def _jalan(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "cekheader", *args],
            cwd=ROOT, capture_output=True, text=True, timeout=30)

    def _url(self, jalur):
        return f"http://127.0.0.1:{self.port}{jalur}"

    def test_version(self):
        hasil = self._jalan("--version")
        self.assertEqual(hasil.returncode, 0)
        self.assertEqual(hasil.stdout.strip(), "cekheader 0.1.0")

    def test_tanpa_argumen_tampilkan_bantuan_exit_0(self):
        hasil = self._jalan()
        self.assertEqual(hasil.returncode, 0)
        self.assertIn("cekheader", hasil.stdout)

    def test_semua_baik_exit_0(self):
        hasil = self._jalan(self._url("/baik"))
        self.assertEqual(hasil.returncode, 0, msg=hasil.stdout + hasil.stderr)
        self.assertIn("Skor keamanan: 100/100 (Grade A)", hasil.stdout)
        self.assertIn("7 baik, 0 lemah, 0 tidak ada", hasil.stdout)

    def test_ada_yang_kurang_exit_1(self):
        hasil = self._jalan(self._url("/lemah"))
        self.assertEqual(hasil.returncode, 1, msg=hasil.stdout + hasil.stderr)
        self.assertIn("Skor keamanan:", hasil.stdout)
        self.assertIn("Cookie: tidak ada cookie", hasil.stdout)

    def test_situs_tak_ada_exit_2(self):
        hasil = self._jalan("http://127.0.0.1:1/")
        self.assertEqual(hasil.returncode, 2)
        self.assertIn("Tidak bisa mengambil", hasil.stderr)

    def test_batas_waktu_nol_exit_2(self):
        hasil = self._jalan(self._url("/baik"), "--batas-waktu", "0")
        self.assertEqual(hasil.returncode, 2)
        self.assertIn("Batas waktu", hasil.stderr)

    def test_batas_waktu_negatif_exit_2(self):
        hasil = self._jalan(self._url("/baik"), "--batas-waktu", "-5")
        self.assertEqual(hasil.returncode, 2)


if __name__ == "__main__":
    unittest.main()
