"""Antarmuka baris perintah CekHeader."""

import argparse
import json
import sys

from . import __version__
from .ambil import GagalAmbil, ambil_header
from .cookie import periksa_cookie
from .periksa import hitung_skor, periksa_semua, ringkasan

LABEL = {
    "baik": "BAIK",
    "lemah": "LEMAH",
    "tidak-ada": "TIDAK ADA",
}


def _tampil_hasil(url_akhir, status, hasil, hasil_cookie):
    print(f"Situs : {url_akhir}")
    print(f"Status: {status}")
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
    hitung = ringkasan(hasil + hasil_cookie)
    print()
    print(f"Ringkasan: {hitung['baik']} baik, {hitung['lemah']} lemah, "
          f"{hitung['tidak-ada']} tidak ada "
          f"(dari {len(hasil) + len(hasil_cookie)} pemeriksaan)")
    skor = hitung_skor(hasil)
    print(f"Skor keamanan: {skor['skor']}/100 (Grade {skor['grade']})")


def _tampil_json(url_akhir, status, hasil, hasil_cookie):
    """Cetak satu objek JSON berisi seluruh hasil pemeriksaan."""
    hitung = ringkasan(hasil + hasil_cookie)
    skor = hitung_skor(hasil)
    print(json.dumps({
        "url": url_akhir,
        "status": status,
        "hasil": hasil,
        "cookie": hasil_cookie,
        "ringkasan": {
            "baik": hitung["baik"],
            "lemah": hitung["lemah"],
            "tidak-ada": hitung["tidak-ada"],
            "total": len(hasil) + len(hasil_cookie),
        },
        "skor": skor["skor"],
        "grade": skor["grade"],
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

    if not args.url:
        parser.print_help()
        return 0

    if args.batas_waktu <= 0:
        print("Batas waktu harus lebih dari 0 detik.", file=sys.stderr)
        return 2

    try:
        jawaban = ambil_header(args.url, batas_waktu=args.batas_waktu)
    except GagalAmbil as e:
        print(str(e), file=sys.stderr)
        return 2

    hasil = periksa_semua(jawaban["header"])
    situs_https = jawaban["url_akhir"].lower().startswith("https://")
    hasil_cookie = periksa_cookie(jawaban.get("set_cookie", []), situs_https)
    if args.json:
        _tampil_json(jawaban["url_akhir"], jawaban["status"], hasil,
                     hasil_cookie)
    else:
        _tampil_hasil(jawaban["url_akhir"], jawaban["status"], hasil,
                      hasil_cookie)

    hitung = ringkasan(hasil + hasil_cookie)
    if hitung["tidak-ada"] or hitung["lemah"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
