"""Unit test cek masa berlaku sertifikat TLS.

Sertifikat self-signed dibuat lokal dengan openssl (tanpa jaringan):
satu berlaku 10 hari (hampir kedaluwarsa -> lemah), satu berlaku
365 hari (masih lama -> baik). Kasus kedaluwarsa dan gagal baca
diuji dengan mock karena sertifikat kedaluwarsa sulit dibuat ulang
secara deterministik.

Jalankan: python3 -m unittest discover -s tests
"""

import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from cekheader.sertifikat import (
    AMBANG_LEMAH_HARI,
    _urai_not_after,
    ambil_sertifikat,
    periksa_sertifikat,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _not_after(days):
    """Tanggal notAfter (format sertifikat) N hari dari sekarang."""
    tanggal = datetime.now(timezone.utc) + timedelta(days=days)
    return tanggal.strftime("%b %d %H:%M:%S %Y GMT")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format, *args):  # diamkan log server
        pass


def _buat_server_tls(sert, kunci):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    konteks = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    konteks.load_cert_chain(sert, kunci)
    server.socket = konteks.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class TestSertifikatLokal(unittest.TestCase):
    """Sertifikat self-signed lokal dengan tanggal kedaluwarsa diketahui."""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="cekheader-tls-")
        cls.server = {}
        for nama, hari in (("pendek", 10), ("panjang", 365)):
            sert = os.path.join(cls.tmpdir, f"{nama}.crt")
            kunci = os.path.join(cls.tmpdir, f"{nama}.key")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", kunci, "-out", sert, "-days", str(hari),
                 "-nodes", "-subj", "/CN=127.0.0.1"],
                check=True, capture_output=True, timeout=60)
            cls.server[nama] = _buat_server_tls(sert, kunci)

    @classmethod
    def tearDownClass(cls):
        for server in cls.server.values():
            server.shutdown()
            server.server_close()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _url(self, nama):
        port = self.server[nama].server_address[1]
        return f"https://127.0.0.1:{port}/"

    def test_ambil_sertifikat_mengembalikan_not_after(self):
        port = self.server["panjang"].server_address[1]
        sert = ambil_sertifikat("127.0.0.1", port)
        self.assertIn("notAfter", sert)
        kedaluwarsa = _urai_not_after(sert["notAfter"])
        sisa = (kedaluwarsa - datetime.now(timezone.utc)).days
        self.assertIn(sisa, (364, 365))

    def test_sertifikat_10_hari_lemah(self):
        hasil = periksa_sertifikat(self._url("pendek"))
        self.assertEqual(hasil["status"], "lemah")
        self.assertIn(hasil["sisa_hari"], (9, 10))
        self.assertTrue(hasil["sisa_hari"] <= AMBANG_LEMAH_HARI)
        self.assertIn("sisa", hasil["nilai"])

    def test_sertifikat_365_hari_baik(self):
        hasil = periksa_sertifikat(self._url("panjang"))
        self.assertEqual(hasil["status"], "baik")
        self.assertIn(hasil["sisa_hari"], (364, 365))
        self.assertTrue(hasil["sisa_hari"] > AMBANG_LEMAH_HARI)

    def test_situs_http_tidak_berlaku(self):
        hasil = periksa_sertifikat("http://127.0.0.1:1/")
        self.assertEqual(hasil["status"], "tidak-ada")
        self.assertIsNone(hasil["sisa_hari"])
        self.assertIn("bukan HTTPS", hasil["saran"])


class TestSertifikatMock(unittest.TestCase):
    """Kasus yang sulit dibuat dengan sertifikat asli: kedaluwarsa,
    gagal baca, dan tanggal tidak terbaca."""

    def test_kedaluwarsa_lemah_sisa_negatif(self):
        with mock.patch("cekheader.sertifikat.ambil_sertifikat",
                        return_value={"notAfter": _not_after(-5)}):
            hasil = periksa_sertifikat("https://contoh.id/")
        self.assertEqual(hasil["status"], "lemah")
        self.assertLess(hasil["sisa_hari"], 0)
        self.assertIn("kedaluwarsa pada", hasil["nilai"])

    def test_40_hari_baik(self):
        with mock.patch("cekheader.sertifikat.ambil_sertifikat",
                        return_value={"notAfter": _not_after(40)}):
            hasil = periksa_sertifikat("https://contoh.id/")
        self.assertEqual(hasil["status"], "baik")
        self.assertIn(hasil["sisa_hari"], (39, 40))

    def test_10_hari_lemah(self):
        with mock.patch("cekheader.sertifikat.ambil_sertifikat",
                        return_value={"notAfter": _not_after(10)}):
            hasil = periksa_sertifikat("https://contoh.id/")
        self.assertEqual(hasil["status"], "lemah")
        self.assertIn(hasil["sisa_hari"], (9, 10))

    def test_gagal_baca_sertifikat_lemah(self):
        with mock.patch("cekheader.sertifikat.ambil_sertifikat",
                        side_effect=OSError("sambungan ditolak")):
            hasil = periksa_sertifikat("https://contoh.id/")
        self.assertEqual(hasil["status"], "lemah")
        self.assertIsNone(hasil["sisa_hari"])
        self.assertIn("Tidak bisa membaca sertifikat", hasil["saran"])

    def test_tanpa_tanggal_kedaluwarsa_lemah(self):
        with mock.patch("cekheader.sertifikat.ambil_sertifikat",
                        return_value={}):
            hasil = periksa_sertifikat("https://contoh.id/")
        self.assertEqual(hasil["status"], "lemah")
        self.assertIsNone(hasil["sisa_hari"])

    def test_url_tanpa_skema_dianggap_https(self):
        with mock.patch("cekheader.sertifikat.ambil_sertifikat",
                        return_value={"notAfter": _not_after(40)}) as ambil:
            hasil = periksa_sertifikat("contoh.id")
        self.assertEqual(hasil["status"], "baik")
        self.assertEqual(ambil.call_args[0][0], "contoh.id")

    def test_urai_not_after(self):
        tanggal = _urai_not_after("Dec 31 23:59:59 2026 GMT")
        self.assertEqual((tanggal.year, tanggal.month, tanggal.day),
                         (2026, 12, 31))
        self.assertEqual(tanggal.tzinfo, timezone.utc)


if __name__ == "__main__":
    unittest.main()
