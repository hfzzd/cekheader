"""Memeriksa flag keamanan cookie dari header Set-Cookie.

Setiap cookie dinilai dari flag-nya:
- Secure: wajib bila situs memakai https (tanpa ini cookie bisa
  bocor lewat koneksi http biasa).
- HttpOnly: wajib — tanpa ini skrip JavaScript bisa membaca cookie
  (risiko pencurian sesi lewat XSS).
- SameSite: harus Lax atau Strict — tanpa ini cookie ikut terkirim
  pada permintaan lintas situs (risiko CSRF).
"""

AMAN_SAMESITE = ("lax", "strict")


def _urai_cookie(nilai):
    """Urai satu nilai Set-Cookie jadi nama + flag yang terpasang."""
    bagian = [b.strip() for b in nilai.split(";")]
    nama_nilai = bagian[0] if bagian else ""
    nama = nama_nilai.split("=", 1)[0].strip() or "(tanpa nama)"
    flag = [b.lower() for b in bagian[1:]]
    samesite = None
    for b in flag:
        if b.startswith("samesite="):
            samesite = b.split("=", 1)[1].strip()
    return {
        "nama": nama,
        "secure": "secure" in flag,
        "httponly": "httponly" in flag,
        "samesite": samesite,
    }


def periksa_cookie(set_cookie, situs_https):
    """Nilai tiap cookie. Kembalikan list hasil (bentuk sama seperti
    hasil periksa header, supaya bisa dihitung ke ringkasan).

    set_cookie: list nilai header Set-Cookie (bisa banyak).
    situs_https: True bila URL akhir memakai https (Secure jadi wajib).
    """
    hasil = []
    for nilai in set_cookie:
        c = _urai_cookie(nilai)
        kurang = []
        if situs_https and not c["secure"]:
            kurang.append("Secure")
        if not c["httponly"]:
            kurang.append("HttpOnly")
        if c["samesite"] not in AMAN_SAMESITE:
            kurang.append("SameSite=Lax/Strict")
        terpasang = []
        if c["secure"]:
            terpasang.append("Secure")
        if c["httponly"]:
            terpasang.append("HttpOnly")
        if c["samesite"] in AMAN_SAMESITE:
            terpasang.append("SameSite=" + c["samesite"].capitalize())
        if kurang:
            status = "lemah"
            saran = "Tambahkan flag: " + ", ".join(kurang) + "."
        else:
            status = "baik"
            saran = "Sudah bagus: " + ", ".join(terpasang) + " terpasang."
        hasil.append({
            "nama": "Cookie: " + c["nama"],
            "ada": True,
            "nilai": nilai,
            "status": status,
            "saran": saran,
        })
    return hasil
