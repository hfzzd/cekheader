"""Antarmuka baris perintah CekHeader."""

import argparse
import json
import sys

from . import __version__
from .ambil import GagalAmbil, ambil_header
from .cookie import periksa_cookie
from .periksa import hitung_skor, periksa_semua, ringkasan
from .sertifikat import periksa_sertifikat

LABEL = {
    "baik": "BAIK",
    "lemah": "LEMAH",
    "tidak-ada": "TIDAK ADA",
}


def _pindai_satu(url, batas_waktu):
    """Pindai satu situs: ambil header + periksa header, cookie, sertifikat.

    Mengembalikan dict hasil pindai (siap tampil manusia/JSON).
    Melempar GagalAmbil bila situs tidak bisa diambil.
    """
    jawaban = ambil_header(url, batas_waktu=batas_waktu)
    hasil = periksa_semua(jawaban["header"])
    situs_https = jawaban["url_akhir"].lower().startswith("https://")
    hasil_cookie = periksa_cookie(jawaban.get("set_cookie", []), situs_https)
    hasil_sertifikat = periksa_sertifikat(jawaban["url_akhir"],
                                          batas_waktu=batas_waktu)
    # Sertifikat ikut ringkasan (seperti cookie) hanya bila situs https;
    # situs http tidak punya sertifikat, jadi tidak dihitung.
    # Skor tetap dari 6 header saja.
    semua = hasil + hasil_cookie
    if situs_https:
        semua.append(hasil_sertifikat)
    hitung = ringkasan(semua)
    skor = hitung_skor(hasil)
    return {
        "url": jawaban["url_akhir"],
        "status": jawaban["status"],
        "hasil": hasil,
        "cookie": hasil_cookie,
        "sertifikat": hasil_sertifikat,
        "https": situs_https,
        "ringkasan": {
            "baik": hitung["baik"],
            "lemah": hitung["lemah"],
            "tidak-ada": hitung["tidak-ada"],
            "total": len(semua),
        },
        "skor": skor["skor"],
        "grade": skor["grade"],
    }


def _tampil_hasil(pindai):
    url_akhir = pindai["url"]
    hasil = pindai["hasil"]
    hasil_cookie = pindai["cookie"]
    sertifikat = pindai["sertifikat"]
    print(f"Situs : {url_akhir}")
    print(f"Status: {pindai['status']}")
    print()
    for h in hasil:
        label = LABEL[h["status"]]
        nilai = h["nilai"] if h["nilai"] is not None else "-"
        print(f"[{label}] {h['nama']}")
        print(f"        Nilai : {nilai}")
        print(f"        Saran : {h['saran']}")
    print()
    if hasil_cookie:
        print("Cookie:")
        for c in hasil_cookie:
            label = LABEL[c["status"]]
            print(f"[{label}] {c['nama']}")
            print(f"        Nilai : {c['nilai']}")
            print(f"        Saran : {c['saran']}")
    else:
        print("Cookie: tidak ada cookie")
    print()
    if pindai["https"]:
        label = LABEL[sertifikat["status"]]
        nilai = sertifikat["nilai"] if sertifikat["nilai"] else "-"
        print("Sertifikat TLS:")
        print(f"[{label}] {sertifikat['nama']}")
        print(f"        Nilai : {nilai}")
        print(f"        Saran : {sertifikat['saran']}")
    else:
        print("Sertifikat TLS: tidak berlaku — bukan HTTPS")
    hitung = pindai["ringkasan"]
    print()
    print(f"Ringkasan: {hitung['baik']} baik, {hitung['lemah']} lemah, "
          f"{hitung['tidak-ada']} tidak ada "
          f"(dari {hitung['total']} pemeriksaan)")
    print(f"Skor keamanan: {pindai['skor']}/100 (Grade {pindai['grade']})")


def _tampil_json(pindai):
    """Cetak satu objek JSON berisi seluruh hasil pemeriksaan."""
    print(json.dumps({
        "url": pindai["url"],
        "status": pindai["status"],
        "hasil": pindai["hasil"],
        "cookie": pindai["cookie"],
        "sertifikat": pindai["sertifikat"],
        "ringkasan": pindai["ringkasan"],
        "skor": pindai["skor"],
        "grade": pindai["grade"],
    }, ensure_ascii=False, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="cekheader",
        description="Periksa header keamanan HTTP sebuah situs.",
    )
    parser.add_argument("url", nargs="?",
                        help="alamat situs, mis. https://contoh.id")
    parser.add_argument("--batas-waktu", type=int, default=10,
                        help="batas waktu mengambil situs, dalam detik "
                        "(bawaan: 10)")
    parser.add_argument("--json", action="store_true",
                        help="cetak hasil sebagai satu objek JSON "
                        "(untuk dibaca program lain)")
    parser.add_argument("--version", action="version",
                        version=f"cekheader {__version__}")
    args = parser.parse_args(argv)

    if args.batas_waktu <= 0:
        print("Batas waktu harus lebih dari 0 detik.", file=sys.stderr)
        return 2

    if not args.url:
        parser.print_help()
        return 0

    try:
        pindai = _pindai_satu(args.url, args.batas_waktu)
    except GagalAmbil as e:
        print(str(e), file=sys.stderr)
        return 2

    if args.json:
        _tampil_json(pindai)
    else:
        _tampil_hasil(pindai)

    hitung = pindai["ringkasan"]
    if hitung["tidak-ada"] or hitung["lemah"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
