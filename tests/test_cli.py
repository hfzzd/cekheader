"""Unit test CLI end-to-end lewat subprocess (`python3 -m cekheader`).

Server lokal dipakai supaya tidak butuh internet. Exit code:
0 = semua pemeriksaan baik, 1 = ada yang lemah/tidak ada,
2 = gagal ambil atau argumen tidak valid.

Jalankan: python3 -m unittest discover -s tests
"""

import json
import os
import subprocess
import sys
import tempfile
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
        self.assertEqual(hasil.stdout.strip(), "cekheader 0.2.0")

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


class TestJSON(unittest.TestCase):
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

    def test_json_semua_baik_exit_0(self):
        hasil = self._jalan(self._url("/baik"), "--json")
        self.assertEqual(hasil.returncode, 0, msg=hasil.stdout + hasil.stderr)
        data = json.loads(hasil.stdout)
        self.assertEqual(data["url"], self._url("/baik"))
        self.assertEqual(data["status"], 200)
        self.assertEqual(data["ringkasan"],
                         {"baik": 7, "lemah": 0, "tidak-ada": 0, "total": 7})
        self.assertEqual(data["skor"], 100)
        self.assertEqual(data["grade"], "A")
        self.assertEqual(len(data["hasil"]), 6)
        self.assertEqual(len(data["cookie"]), 1)
        # Situs http: sertifikat tidak berlaku, tetap ada di JSON.
        self.assertEqual(data["sertifikat"]["status"], "tidak-ada")

    def test_json_ada_yang_kurang_exit_1_skor_cocok(self):
        hasil = self._jalan(self._url("/lemah"), "--json")
        self.assertEqual(hasil.returncode, 1, msg=hasil.stdout + hasil.stderr)
        data = json.loads(hasil.stdout)
        self.assertEqual(data["ringkasan"],
                         {"baik": 1, "lemah": 0, "tidak-ada": 5, "total": 6})
        self.assertEqual(data["skor"], 12)
        self.assertEqual(data["grade"], "E")
        self.assertEqual(data["cookie"], [])

    def test_json_situs_tak_ada_exit_2_bukan_json(self):
        hasil = self._jalan("http://127.0.0.1:1/", "--json")
        self.assertEqual(hasil.returncode, 2)
        self.assertIn("Tidak bisa mengambil", hasil.stderr)


class TestDariBerkas(unittest.TestCase):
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

    def _tulis_berkas(self, isi):
        berkas = tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False, encoding="utf-8")
        berkas.write(isi)
        berkas.close()
        self.addCleanup(os.unlink, berkas.name)
        return berkas.name

    def test_campur_baik_lemah_gagal_exit_2_tetap_lanjut(self):
        # URL gagal di tengah: pindai harus lanjut ke URL sesudahnya.
        jalur = self._tulis_berkas(
            f"# komentar\n\n{self._url('/baik')}\n"
            f"http://127.0.0.1:1/\n{self._url('/lemah')}\n")
        hasil = self._jalan("--dari-berkas", jalur)
        self.assertEqual(hasil.returncode, 2, msg=hasil.stdout + hasil.stderr)
        self.assertIn("skor 100/100 (Grade A)", hasil.stdout)
        self.assertIn("GAGAL", hasil.stdout)
        self.assertIn("skor 12/100 (Grade E)", hasil.stdout)

    def test_dari_berkas_json_array_exit_2(self):
        jalur = self._tulis_berkas(
            f"{self._url('/baik')}\nhttp://127.0.0.1:1/\n")
        hasil = self._jalan("--dari-berkas", jalur, "--json")
        self.assertEqual(hasil.returncode, 2, msg=hasil.stdout + hasil.stderr)
        data = json.loads(hasil.stdout)
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0]["skor"], 100)
        self.assertTrue(data[1]["gagal"])
        self.assertIn("alasan", data[1])

    def test_dari_berkas_semua_baik_exit_0(self):
        jalur = self._tulis_berkas(f"{self._url('/baik')}\n")
        hasil = self._jalan("--dari-berkas", jalur)
        self.assertEqual(hasil.returncode, 0, msg=hasil.stdout + hasil.stderr)
        self.assertIn("skor 100/100", hasil.stdout)

    def test_dari_berkas_ada_temuan_exit_1(self):
        jalur = self._tulis_berkas(f"{self._url('/lemah')}\n")
        hasil = self._jalan("--dari-berkas", jalur)
        self.assertEqual(hasil.returncode, 1, msg=hasil.stdout + hasil.stderr)

    def test_berkas_tidak_ada_exit_2(self):
        hasil = self._jalan("--dari-berkas", "/tmp/tidak-ada-cekheader.txt")
        self.assertEqual(hasil.returncode, 2)
        self.assertIn("Berkas tidak ditemukan", hasil.stderr)

    def test_berkas_kosong_hanya_komentar_exit_2(self):
        jalur = self._tulis_berkas("# cuma komentar\n\n")
        hasil = self._jalan("--dari-berkas", jalur)
        self.assertEqual(hasil.returncode, 2)
        self.assertIn("tidak berisi URL", hasil.stderr)

    def test_url_dan_berkas_bersamaan_exit_2(self):
        jalur = self._tulis_berkas(f"{self._url('/baik')}\n")
        hasil = self._jalan(self._url("/baik"), "--dari-berkas", jalur)
        self.assertEqual(hasil.returncode, 2)
        self.assertIn("tidak bisa dipakai bersamaan", hasil.stderr)


if __name__ == "__main__":
    unittest.main()
