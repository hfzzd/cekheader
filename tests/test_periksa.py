"""Unit test pemeriksaan 6 header keamanan + skor/grade + cookie.

Jalankan: python3 -m unittest discover -s tests
"""

import unittest

from cekheader.cookie import periksa_cookie
from cekheader.periksa import hitung_skor, periksa_semua, ringkasan

HSTS_BAIK = "max-age=31536000; includeSubDomains"
CSP_BAIK = "default-src 'self'"
HEADER_BAIK = {
    "strict-transport-security": HSTS_BAIK,
    "content-security-policy": CSP_BAIK,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=()",
}


def _status(hasil, nama):
    for h in hasil:
        if h["nama"] == nama:
            return h["status"]
    raise AssertionError(f"tidak ada hasil untuk {nama}")


class TestHSTS(unittest.TestCase):
    def test_baik(self):
        hasil = periksa_semua({"strict-transport-security": HSTS_BAIK})
        self.assertEqual(_status(hasil, "Strict-Transport-Security"), "baik")

    def test_tidak_ada(self):
        self.assertEqual(_status(periksa_semua({}),
                                 "Strict-Transport-Security"), "tidak-ada")

    def test_max_age_rendah(self):
        hasil = periksa_semua(
            {"strict-transport-security": "max-age=86400; includeSubDomains"})
        self.assertEqual(_status(hasil, "Strict-Transport-Security"), "lemah")

    def test_tanpa_include_subdomains(self):
        hasil = periksa_semua(
            {"strict-transport-security": "max-age=31536000"})
        self.assertEqual(_status(hasil, "Strict-Transport-Security"), "lemah")

    def test_tanpa_max_age(self):
        hasil = periksa_semua(
            {"strict-transport-security": "includeSubDomains"})
        self.assertEqual(_status(hasil, "Strict-Transport-Security"), "lemah")


class TestCSP(unittest.TestCase):
    def test_baik(self):
        self.assertEqual(_status(periksa_semua(
            {"content-security-policy": CSP_BAIK}),
            "Content-Security-Policy"), "baik")

    def test_tidak_ada(self):
        self.assertEqual(_status(periksa_semua({}),
                                 "Content-Security-Policy"), "tidak-ada")

    def test_unsafe_inline(self):
        hasil = periksa_semua({"content-security-policy":
                               "default-src 'self' 'unsafe-inline'"})
        self.assertEqual(_status(hasil, "Content-Security-Policy"), "lemah")

    def test_unsafe_eval(self):
        hasil = periksa_semua({"content-security-policy":
                               "script-src 'unsafe-eval'"})
        self.assertEqual(_status(hasil, "Content-Security-Policy"), "lemah")


class TestHeaderLain(unittest.TestCase):
    def test_semua_baik(self):
        hasil = periksa_semua(HEADER_BAIK)
        self.assertEqual(ringkasan(hasil),
                         {"baik": 6, "lemah": 0, "tidak-ada": 0})

    def test_semua_tidak_ada(self):
        hasil = periksa_semua({})
        self.assertEqual(ringkasan(hasil),
                         {"baik": 0, "lemah": 0, "tidak-ada": 6})

    def test_x_frame_deny_dan_sameorigin_baik(self):
        for nilai in ("DENY", "SAMEORIGIN", "deny", "sameorigin"):
            hasil = periksa_semua({"x-frame-options": nilai})
            self.assertEqual(_status(hasil, "X-Frame-Options"), "baik",
                             msg=nilai)

    def test_x_frame_allow_from_lemah(self):
        hasil = periksa_semua(
            {"x-frame-options": "ALLOW-FROM https://contoh.id"})
        self.assertEqual(_status(hasil, "X-Frame-Options"), "lemah")

    def test_x_frame_tidak_ada(self):
        self.assertEqual(_status(periksa_semua({}),
                                 "X-Frame-Options"), "tidak-ada")

    def test_nosniff_baik_dan_lemah(self):
        self.assertEqual(_status(periksa_semua(
            {"x-content-type-options": "nosniff"}),
            "X-Content-Type-Options"), "baik")
        self.assertEqual(_status(periksa_semua(
            {"x-content-type-options": "sniff"}),
            "X-Content-Type-Options"), "lemah")

    def test_referrer_policy(self):
        self.assertEqual(_status(periksa_semua(
            {"referrer-policy": "no-referrer"}),
            "Referrer-Policy"), "baik")
        self.assertEqual(_status(periksa_semua(
            {"referrer-policy": "unsafe-url"}),
            "Referrer-Policy"), "lemah")

    def test_referrer_policy_multi_nilai_terakhir_aman_baik(self):
        # github.com mengirim dua nilai; browser memakai nilai terakhir
        # yang dikenali, jadi nilai terakhir yang menentukan.
        self.assertEqual(_status(periksa_semua(
            {"referrer-policy":
             "origin-when-cross-origin, strict-origin-when-cross-origin"}),
            "Referrer-Policy"), "baik")

    def test_referrer_policy_multi_nilai_terakhir_tidak_aman_lemah(self):
        self.assertEqual(_status(periksa_semua(
            {"referrer-policy":
             "strict-origin-when-cross-origin, unsafe-url"}),
            "Referrer-Policy"), "lemah")

    def test_referrer_policy_multi_nilai_spasi_dan_huruf_besar(self):
        self.assertEqual(_status(periksa_semua(
            {"referrer-policy":
             "  Origin-WHEN-Cross-Origin , NO-REFERRER  "}),
            "Referrer-Policy"), "baik")

    def test_permissions_policy_ada_saja_baik(self):
        self.assertEqual(_status(periksa_semua(
            {"permissions-policy": "camera=()"}),
            "Permissions-Policy"), "baik")
        self.assertEqual(_status(periksa_semua({}),
                                 "Permissions-Policy"), "tidak-ada")


class TestSkorGrade(unittest.TestCase):
    def test_semua_baik_100_A(self):
        self.assertEqual(hitung_skor(periksa_semua(HEADER_BAIK)),
                         {"skor": 100, "grade": "A"})

    def test_semua_tidak_ada_0_E(self):
        self.assertEqual(hitung_skor(periksa_semua({})),
                         {"skor": 0, "grade": "E"})

    def test_hsts_csp_baik_saja_50_D(self):
        header = {"strict-transport-security": HSTS_BAIK,
                  "content-security-policy": CSP_BAIK}
        self.assertEqual(hitung_skor(periksa_semua(header)),
                         {"skor": 50, "grade": "D"})

    def test_lima_baik_satu_tidak_ada_88_B(self):
        header = dict(HEADER_BAIK)
        del header["permissions-policy"]
        self.assertEqual(hitung_skor(periksa_semua(header)),
                         {"skor": 88, "grade": "B"})

    def test_hsts_lemah_sisanya_baik_88_B(self):
        header = dict(HEADER_BAIK)
        header["strict-transport-security"] = "max-age=31536000"
        self.assertEqual(hitung_skor(periksa_semua(header)),
                         {"skor": 88, "grade": "B"})

    def test_semua_lemah_50_D(self):
        header = {
            "strict-transport-security": "max-age=100",
            "content-security-policy": "default-src 'unsafe-inline'",
            "x-content-type-options": "sniff",
            "x-frame-options": "ALLOW-FROM https://contoh.id",
            "referrer-policy": "unsafe-url",
            "permissions-policy": "camera=()",
        }
        # Permissions-Policy selalu "baik" bila ada -> peroleh 4,5/8 = 56/D
        self.assertEqual(hitung_skor(periksa_semua(header)),
                         {"skor": 56, "grade": "D"})


class TestCookie(unittest.TestCase):
    def test_cookie_baik_semua_flag(self):
        hasil = periksa_cookie(
            ["sesi=abc; Secure; HttpOnly; SameSite=Lax"], True)
        self.assertEqual(len(hasil), 1)
        self.assertEqual(hasil[0]["status"], "baik")
        self.assertEqual(hasil[0]["nama"], "Cookie: sesi")

    def test_tanpa_httponly_lemah(self):
        hasil = periksa_cookie(["sesi=abc; Secure; SameSite=Lax"], True)
        self.assertEqual(hasil[0]["status"], "lemah")
        self.assertIn("HttpOnly", hasil[0]["saran"])

    def test_samesite_none_lemah(self):
        hasil = periksa_cookie(
            ["iklan=x; Secure; HttpOnly; SameSite=None"], True)
        self.assertEqual(hasil[0]["status"], "lemah")

    def test_secure_tidak_wajib_bila_http(self):
        hasil = periksa_cookie(["sesi=abc; HttpOnly; SameSite=Strict"], False)
        self.assertEqual(hasil[0]["status"], "baik")

    def test_tanpa_samesite_lemah(self):
        hasil = periksa_cookie(["sesi=abc; Secure; HttpOnly"], True)
        self.assertEqual(hasil[0]["status"], "lemah")

    def test_tidak_ada_cookie(self):
        self.assertEqual(periksa_cookie([], True), [])


if __name__ == "__main__":
    unittest.main()
