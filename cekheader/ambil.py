"""Mengambil header HTTP dari sebuah URL (stdlib saja)."""

import ssl
import urllib.error
import urllib.request


class GagalAmbil(Exception):
    """URL tidak bisa diambil (jaringan, DNS, sertifikat, dsb.)."""


def normalisasi_url(url):
    """Tambah https:// bila pengguna menulis alamat tanpa skema."""
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    return url


def ambil_header(url, batas_waktu=10):
    """Ambil header respons HTTP dari URL.

    Mengembalikan dict: url_akhir, status, header (kunci huruf kecil).
    Mengikuti redirect otomatis (perilaku bawaan urllib).
    Melempar GagalAmbil bila situs tidak bisa dihubungi.
    """
    url = normalisasi_url(url)
    permintaan = urllib.request.Request(url, method="GET", headers={
        "User-Agent": "CekHeader/0.1.0 (pemindai header keamanan)",
    })
    konteks = ssl.create_default_context()
    try:
        with urllib.request.urlopen(permintaan, timeout=batas_waktu,
                                    context=konteks) as jawaban:
            return {
                "url_akhir": jawaban.geturl(),
                "status": jawaban.status,
                "header": {k.lower(): v for k, v in jawaban.headers.items()},
                # Daftar semua Set-Cookie (bisa banyak); dict header di atas
                # hanya menyimpan satu nilai per nama, jadi cookie yang
                # berulang akan hilang bila hanya memakai dict.
                "set_cookie": jawaban.headers.get_all("Set-Cookie", []),
            }
    except urllib.error.HTTPError as e:
        # Situs menjawab dengan status error (404/500/dsb.) — headernya
        # tetap bisa diperiksa, jadi kembalikan seperti jawaban biasa.
        return {
            "url_akhir": e.geturl(),
            "status": e.code,
            "header": {k.lower(): v for k, v in e.headers.items()},
            "set_cookie": e.headers.get_all("Set-Cookie", []),
        }
    except (urllib.error.URLError, ssl.SSLError, TimeoutError,
            ValueError) as e:
        raise GagalAmbil(f"Tidak bisa mengambil {url}: {e}") from e
