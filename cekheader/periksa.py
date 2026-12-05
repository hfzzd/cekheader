"""Memeriksa 6 header keamanan HTTP yang paling penting.

Setiap pemeriksaan mengembalikan dict:
    nama, ada, nilai, status, saran
Status: "baik" | "lemah" | "tidak-ada".
"""

import re


def _hasil(nama, nilai, status, saran):
    return {
        "nama": nama,
        "ada": nilai is not None,
        "nilai": nilai,
        "status": status,
        "saran": saran,
    }


def _periksa_hsts(header):
    nilai = header.get("strict-transport-security")
    if nilai is None:
        return _hasil("Strict-Transport-Security", None, "tidak-ada",
                      "Tambahkan: Strict-Transport-Security: "
                      "max-age=31536000; includeSubDomains")
    cocok = re.search(r"max-age\s*=\s*(\d+)", nilai)
    max_age = int(cocok.group(1)) if cocok else 0
    if max_age >= 31536000 and "includesubdomains" in nilai.lower():
        return _hasil("Strict-Transport-Security", nilai, "baik",
                      "Sudah bagus: max-age minimal 1 tahun + includeSubDomains.")
    if max_age >= 31536000:
        return _hasil("Strict-Transport-Security", nilai, "lemah",
                      "Tambahkan includeSubDomains supaya sub-domain ikut terlindungi.")
    return _hasil("Strict-Transport-Security", nilai, "lemah",
                  "Naikkan max-age ke minimal 31536000 (1 tahun) "
                  "dan tambahkan includeSubDomains.")


def _periksa_csp(header):
    nilai = header.get("content-security-policy")
    if nilai is None:
        return _hasil("Content-Security-Policy", None, "tidak-ada",
                      "Tambahkan Content-Security-Policy untuk membatasi "
                      "dari mana skrip/gambar boleh dimuat (cegah XSS).")
    rendah = nilai.lower()
    if "unsafe-inline" in rendah or "unsafe-eval" in rendah:
        return _hasil("Content-Security-Policy", nilai, "lemah",
                      "Hindari 'unsafe-inline'/'unsafe-eval' — longgarkan "
                      "perlindungan XSS. Pakai nonce atau hash untuk skrip inline.")
    return _hasil("Content-Security-Policy", nilai, "baik",
                  "Sudah bagus: ada dan tanpa 'unsafe-inline'/'unsafe-eval'.")


def _periksa_nosniff(header):
    nilai = header.get("x-content-type-options")
    if nilai is None:
        return _hasil("X-Content-Type-Options", None, "tidak-ada",
                      "Tambahkan: X-Content-Type-Options: nosniff")
    if nilai.strip().lower() == "nosniff":
        return _hasil("X-Content-Type-Options", nilai, "baik",
                      "Sudah bagus: nosniff mencegah browser menebak tipe konten.")
    return _hasil("X-Content-Type-Options", nilai, "lemah",
                  "Ubah nilainya menjadi: nosniff")


def _periksa_frame(header):
    nilai = header.get("x-frame-options")
    if nilai is None:
        return _hasil("X-Frame-Options", None, "tidak-ada",
                      "Tambahkan: X-Frame-Options: DENY (atau SAMEORIGIN) "
                      "supaya situs tidak bisa dibingkai (cegah clickjacking).")
    if nilai.strip().upper() in ("DENY", "SAMEORIGIN"):
        return _hasil("X-Frame-Options", nilai, "baik",
                      "Sudah bagus: situs tidak bisa dibingkai sembarangan.")
    return _hasil("X-Frame-Options", nilai, "lemah",
                  "Pakai DENY atau SAMEORIGIN; ALLOW-FROM sudah tidak "
                  "didukung browser modern.")


def _periksa_referrer(header):
    nilai = header.get("referrer-policy")
    aman = {"no-referrer", "same-origin", "strict-origin",
            "strict-origin-when-cross-origin", "no-referrer-when-downgrade"}
    if nilai is None:
        return _hasil("Referrer-Policy", None, "tidak-ada",
                      "Tambahkan: Referrer-Policy: "
                      "strict-origin-when-cross-origin")
    # Nilai boleh lebih dari satu, dipisah koma (mis. github.com mengirim
    # "origin-when-cross-origin, strict-origin-when-cross-origin").
    # Per spesifikasi, bila ada beberapa nilai, browser memakai nilai
    # terakhir yang dikenali — jadi nilai terakhir yang menentukan.
    bagian = [b.strip().lower() for b in nilai.split(",") if b.strip()]
    nilai_akhir = bagian[-1] if bagian else nilai.strip().lower()
    if nilai_akhir in aman:
        return _hasil("Referrer-Policy", nilai, "baik",
                      "Sudah bagus: URL sensitif tidak bocor ke situs lain.")
    return _hasil("Referrer-Policy", nilai, "lemah",
                  "Pakai strict-origin-when-cross-origin atau no-referrer.")


def _periksa_permissions(header):
    nilai = header.get("permissions-policy")
    if nilai is None:
        return _hasil("Permissions-Policy", None, "tidak-ada",
                      "Tambahkan Permissions-Policy untuk mematikan fitur "
                      "browser yang tidak dipakai (mis. camera=(), microphone=()).")
    return _hasil("Permissions-Policy", nilai, "baik",
                  "Sudah bagus: ada kebijakan izin fitur browser.")


PEMERIKSA = [
    _periksa_hsts,
    _periksa_csp,
    _periksa_nosniff,
    _periksa_frame,
    _periksa_referrer,
    _periksa_permissions,
]


def periksa_semua(header):
    """Periksa semua header keamanan. Kembalikan list hasil berurutan."""
    return [periksa(header) for periksa in PEMERIKSA]


def ringkasan(hasil):
    """Hitung jumlah per status dari list hasil pemeriksaan."""
    hitung = {"baik": 0, "lemah": 0, "tidak-ada": 0}
    for h in hasil:
        hitung[h["status"]] += 1
    return hitung


# Bobot tiap header saat menghitung skor: HSTS & CSP berbobot 2x karena
# paling berdampak (koneksi aman + cegah XSS); header lain berbobot 1x.
BOBOT = {
    "Strict-Transport-Security": 2,
    "Content-Security-Policy": 2,
    "X-Content-Type-Options": 1,
    "X-Frame-Options": 1,
    "Referrer-Policy": 1,
    "Permissions-Policy": 1,
}


def hitung_skor(hasil):
    """Hitung skor keamanan 0-100 + grade huruf dari hasil pemeriksaan.

    baik = bobot penuh, lemah = setengah bobot, tidak-ada = 0.
    Grade: A >= 90, B >= 75, C >= 60, D >= 40, E di bawah itu.
    """
    maks = sum(BOBOT.get(h["nama"], 1) for h in hasil)
    if maks == 0:
        return {"skor": 0, "grade": "E"}
    peroleh = 0.0
    for h in hasil:
        bobot = BOBOT.get(h["nama"], 1)
        if h["status"] == "baik":
            peroleh += bobot
        elif h["status"] == "lemah":
            peroleh += bobot / 2
    skor = round(100 * peroleh / maks)
    if skor >= 90:
        grade = "A"
    elif skor >= 75:
        grade = "B"
    elif skor >= 60:
        grade = "C"
    elif skor >= 40:
        grade = "D"
    else:
        grade = "E"
    return {"skor": skor, "grade": grade}
