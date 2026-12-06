"""Memeriksa masa berlaku sertifikat TLS sebuah situs (stdlib saja).

Jabat tangan TLS dilakukan terpisah dari pengambilan header, dengan
konteks yang TIDAK memverifikasi sertifikat: sertifikat hanya dibaca,
bukan dipercaya. Yang dinilai hanya tanggal kedaluwarsanya (notAfter):
- baik  : sisa masa berlaku lebih dari 30 hari
- lemah : sisa 30 hari atau kurang, atau sudah kedaluwarsa

Hanya berlaku untuk URL https; situs http tidak punya sertifikat.
"""

import base64
import os
import socket
import ssl
import tempfile
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

# Batas peringatan: sertifikat yang tinggal 30 hari atau kurang
# sebaiknya segera diperbarui (perpanjangan butuh waktu + jaga-jaga).
AMBANG_LEMAH_HARI = 30


def _sambung(host, port, batas_waktu):
    """Buka koneksi TCP ke host:port.

    Bila env menyediakan https_proxy (seperti di VM ini), sambung lewat
    proxy dengan HTTP CONNECT — cara yang sama seperti urllib saat
    mengambil header. Bila proxy gagal, coba sambung langsung.
    """
    proxy = urllib.request.getproxies().get("https")
    if proxy and not urllib.request.proxy_bypass_environment(host):
        p = urlparse(proxy)
        try:
            return _sambung_lewat_proxy(p, host, port, batas_waktu)
        except OSError:
            pass  # jatuh ke sambungan langsung di bawah
    return socket.create_connection((host, port), timeout=batas_waktu)


def _sambung_lewat_proxy(p, host, port, batas_waktu):
    soket = socket.create_connection((p.hostname, p.port or 8080),
                                     timeout=batas_waktu)
    try:
        baris = [f"CONNECT {host}:{port} HTTP/1.1",
                 f"Host: {host}:{port}"]
        if p.username and p.password:
            kred = base64.b64encode(
                f"{p.username}:{p.password}".encode()).decode()
            baris.append(f"Proxy-Authorization: Basic {kred}")
        baris += ["", ""]
        soket.sendall("\r\n".join(baris).encode())
        jawaban = b""
        while b"\r\n\r\n" not in jawaban:
            potong = soket.recv(4096)
            if not potong:
                raise OSError("Proxy menutup koneksi saat CONNECT.")
            jawaban += potong
        status = jawaban.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        if " 200 " not in status:
            raise OSError(f"Proxy menolak CONNECT: {status}")
        return soket
    except Exception:
        soket.close()
        raise


def _urai_not_after(teks):
    """Urai tanggal notAfter sertifikat ('Dec 31 23:59:59 2026 GMT')."""
    return datetime.strptime(teks, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc)


def ambil_sertifikat(host, port=443, batas_waktu=10):
    """Ambil sertifikat mentah dari server lewat jabat tangan TLS.

    Mengembalikan dict peercert (berisi 'notAfter', 'subject', dsb.).
    Melempar OSError/ssl.SSLError bila tidak bisa terhubung.

    Catatan: konteks memakai CERT_NONE supaya sertifikat hanya dibaca,
    bukan dipercaya — tapi dengan CERT_NONE, getpeercert() mengembalikan
    dict kosong, jadi sertifikat diambil dalam bentuk DER lalu diurai
    dengan ssl._ssl._test_decode_cert (stdlib).
    """
    konteks = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    konteks.check_hostname = False
    konteks.verify_mode = ssl.CERT_NONE
    with _sambung(host, port, batas_waktu) as soket:
        with konteks.wrap_socket(soket, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise OSError("Server tidak mengirim sertifikat.")
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem",
                                     delete=False) as berkas:
        berkas.write(pem)
        jalur = berkas.name
    try:
        return ssl._ssl._test_decode_cert(jalur)
    finally:
        os.unlink(jalur)


def periksa_sertifikat(url, batas_waktu=10):
    """Nilai masa berlaku sertifikat TLS. Kembalikan dict hasil
    (bentuk sama seperti hasil periksa header, ditambah kunci
    'sisa_hari' dan 'kedaluwarsa').

    url: alamat situs (boleh tanpa skema; tanpa skema dianggap https).
    """
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        return {
            "nama": "Sertifikat TLS",
            "ada": False,
            "nilai": None,
            "status": "tidak-ada",
            "saran": "Tidak berlaku — situs bukan HTTPS.",
            "sisa_hari": None,
            "kedaluwarsa": None,
        }

    host = parsed.hostname
    port = parsed.port or 443
    try:
        sert = ambil_sertifikat(host, port, batas_waktu=batas_waktu)
    except Exception as e:  # noqa: BLE001 - semua gagal baca = lemah
        return {
            "nama": "Sertifikat TLS",
            "ada": False,
            "nilai": None,
            "status": "lemah",
            "saran": f"Tidak bisa membaca sertifikat: {e}",
            "sisa_hari": None,
            "kedaluwarsa": None,
        }

    not_after = sert.get("notAfter")
    if not not_after:
        return {
            "nama": "Sertifikat TLS",
            "ada": True,
            "nilai": None,
            "status": "lemah",
            "saran": "Tidak bisa membaca tanggal kedaluwarsa sertifikat.",
            "sisa_hari": None,
            "kedaluwarsa": None,
        }

    kedaluwarsa = _urai_not_after(not_after)
    sisa_hari = (kedaluwarsa - datetime.now(timezone.utc)).days
    tanggal = kedaluwarsa.strftime("%Y-%m-%d")
    if sisa_hari < 0:
        return {
            "nama": "Sertifikat TLS",
            "ada": True,
            "nilai": f"kedaluwarsa pada {tanggal}",
            "status": "lemah",
            "saran": "Sertifikat sudah kedaluwarsa — perbarui segera, "
                     "pengunjung akan melihat peringatan browser.",
            "sisa_hari": sisa_hari,
            "kedaluwarsa": tanggal,
        }
    if sisa_hari <= AMBANG_LEMAH_HARI:
        return {
            "nama": "Sertifikat TLS",
            "ada": True,
            "nilai": f"berlaku sampai {tanggal} (sisa {sisa_hari} hari)",
            "status": "lemah",
            "saran": "Sertifikat hampir kedaluwarsa — perbarui sebelum "
                     "tanggal kedaluwarsa.",
            "sisa_hari": sisa_hari,
            "kedaluwarsa": tanggal,
        }
    return {
        "nama": "Sertifikat TLS",
        "ada": True,
        "nilai": f"berlaku sampai {tanggal} (sisa {sisa_hari} hari)",
        "status": "baik",
        "saran": "Sudah bagus: sertifikat masih berlaku lama.",
        "sisa_hari": sisa_hari,
        "kedaluwarsa": tanggal,
    }
