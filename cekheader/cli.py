"""Antarmuka baris perintah CekHeader."""

import argparse
import sys

from . import __version__
from .ambil import GagalAmbil, ambil_header
from .periksa import hitung_skor, periksa_semua, ringkasan

LABEL = {
    "baik": "BAIK",
    "lemah": "LEMAH",
    "tidak-ada": "TIDAK ADA",
}


def _tampil_hasil(url_akhir, status, hasil):
    print(f"Situs : {url_akhir}")
    print(f"Status: {status}")
    print()
    for h in hasil:
        label = LABEL[h["status"]]
        nilai = h["nilai"] if h["nilai"] is not None else "-"
        print(f"[{label}] {h['nama']}")
        print(f"        Nilai : {nilai}")
        print(f"        Saran : {h['saran']}")
    hitung = ringkasan(hasil)
    print()
    print(f"Ringkasan: {hitung['baik']} baik, {hitung['lemah']} lemah, "
          f"{hitung['tidak-ada']} tidak ada "
          f"(dari {len(hasil)} header diperiksa)")
    skor = hitung_skor(hasil)
    print(f"Skor keamanan: {skor['skor']}/100 (Grade {skor['grade']})")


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
    _tampil_hasil(jawaban["url_akhir"], jawaban["status"], hasil)

    hitung = ringkasan(hasil)
    if hitung["tidak-ada"] or hitung["lemah"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
