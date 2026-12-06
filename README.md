# CekHeader

Pemindai header keamanan HTTP untuk situs Indonesia — CLI Python
(stdlib saja, tanpa dependensi luar).

Banyak situs UMKM, kampus, dan instansi di Indonesia berjalan tanpa
header keamanan dasar (HSTS, CSP, dan kawan-kawan), sehingga rentan
clickjacking, XSS, dan pencurian cookie sesi. CekHeader memeriksa
sebuah situs, memberi verdict per header, skor 0–100 + grade huruf,
dan saran perbaikan berbahasa Indonesia — tanpa mengirim data ke mana
pun selain situs yang diperiksa.

## Instalasi

Butuh Python 3.9 atau lebih baru. Tidak ada dependensi luar.

```sh
git clone https://github.com/hfzzd/cekheader
cd cekheader
python3 -m cekheader https://contoh.id
```

Supaya perintah `cekheader` tersedia di mana saja:

```sh
pip install .
cekheader https://contoh.id
```

## Penggunaan

```sh
cekheader URL [--batas-waktu N] [--json] [--version]
cekheader --dari-berkas BERKAS [--json]
```

| Perintah | Arti |
| --- | --- |
| `cekheader https://contoh.id` | Periksa header keamanan situs tersebut |
| `cekheader contoh.id` | URL tanpa skema otomatis dianggap `https://` |
| `cekheader URL --batas-waktu 5` | Batas waktu mengambil situs 5 detik (bawaan: 10) |
| `cekheader URL --json` | Cetak hasil sebagai satu objek JSON (untuk dibaca program lain) |
| `cekheader --dari-berkas situs.txt` | Periksa semua URL di berkas, satu URL per baris |
| `cekheader --dari-berkas situs.txt --json` | Sama, tapi hasilnya satu array JSON |
| `cekheader --version` | Tampilkan versi |

Kode keluar: `0` = semua pemeriksaan baik; `1` = ada yang lemah
atau tidak ada; `2` = situs tidak bisa diambil atau argumen tidak
valid. Untuk `--dari-berkas`: `2` bila ada situs yang gagal
diambil, `1` bila ada temuan tapi semua situs terambil, `0` bila
semua situs baik.

## Contoh keluaran

### Situs dengan semua header baik (server lokal, 6 Des 2026)

```sh
$ python3 -m cekheader http://127.0.0.1:8771/
Situs : http://127.0.0.1:8771/
Status: 200

[BAIK] Strict-Transport-Security
        Nilai : max-age=31536000; includeSubDomains
        Saran : Sudah bagus: max-age minimal 1 tahun + includeSubDomains.
[BAIK] Content-Security-Policy
        Nilai : default-src 'self'
        Saran : Sudah bagus: ada dan tanpa 'unsafe-inline'/'unsafe-eval'.
[BAIK] X-Content-Type-Options
        Nilai : nosniff
        Saran : Sudah bagus: nosniff mencegah browser menebak tipe konten.
[BAIK] X-Frame-Options
        Nilai : DENY
        Saran : Sudah bagus: situs tidak bisa dibingkai sembarangan.
[BAIK] Referrer-Policy
        Nilai : strict-origin-when-cross-origin
        Saran : Sudah bagus: URL sensitif tidak bocor ke situs lain.
[BAIK] Permissions-Policy
        Nilai : camera=(), microphone=()
        Saran : Sudah bagus: ada kebijakan izin fitur browser.

Cookie:
[BAIK] Cookie: sesi
        Nilai : sesi=abc; Secure; HttpOnly; SameSite=Lax
        Saran : Sudah bagus: Secure, HttpOnly, SameSite=Lax terpasang.

Sertifikat TLS: tidak berlaku — bukan HTTPS

Ringkasan: 7 baik, 0 lemah, 0 tidak ada (dari 7 pemeriksaan)
Skor keamanan: 100/100 (Grade A)
```

### Situs publik (github.com, 6 Des 2026)

Contoh nyata: bahkan situs besar pun bisa punya catatan. Nilai CSP
dan cookie sesi di bawah dipotong demi keterbacaan.

```text
Situs : https://github.com
Status: 200

[BAIK] Strict-Transport-Security
        Nilai : max-age=31536000; includeSubdomains; preload
[LEMAH] Content-Security-Policy
        Nilai : default-src 'none'; ... style-src 'unsafe-inline' ... (sangat panjang)
        Saran : Hindari 'unsafe-inline'/'unsafe-eval' — longgarkan perlindungan XSS.
[BAIK] X-Content-Type-Options
        Nilai : nosniff
[BAIK] X-Frame-Options
        Nilai : deny
[BAIK] Referrer-Policy
        Nilai : origin-when-cross-origin, strict-origin-when-cross-origin
        Saran : Sudah bagus: URL sensitif tidak bocor ke situs lain.
[TIDAK ADA] Permissions-Policy
        Nilai : -
        Saran : Tambahkan Permissions-Policy untuk mematikan fitur browser yang tidak dipakai.

Cookie:
[BAIK] Cookie: _gh_sess
        Nilai : _gh_sess=...; path=/; HttpOnly; secure; SameSite=Lax
[LEMAH] Cookie: _octo
        Nilai : _octo=...; secure; SameSite=Lax
        Saran : Tambahkan flag: HttpOnly.
[BAIK] Cookie: logged_in
        Nilai : logged_in=no; ...; HttpOnly; secure; SameSite=Lax

Sertifikat TLS:
[BAIK] Sertifikat TLS
        Nilai : berlaku sampai 4096-01-01 (sisa 755712 hari)
        Saran : Sudah bagus: sertifikat masih berlaku lama.

Ringkasan: 7 baik, 2 lemah, 1 tidak ada (dari 10 pemeriksaan)
Skor keamanan: 75/100 (Grade B)
```

Dibanding 5 Des 2026 (skor 69/C), github.com kini naik ke 75/B:
Referrer-Policy yang kemarin dinilai LEMAH karena mengirim dua nilai
kini dinilai BAIK — browser memakai nilai terakhir yang dikenali,
dan nilai terakhir github.com (`strict-origin-when-cross-origin`)
aman. Sertifikat TLS juga ikut dihitung di ringkasan sejak v0.2.0.

## Mode --json

Untuk dibaca program lain (mis. skrip monitoring atau CI): hasil
yang sama, dalam satu objek JSON. Ringkasan, skor, dan grade sama
persis dengan tampilan manusia; kode keluar tetap 0/1/2.

```sh
$ python3 -m cekheader http://127.0.0.1:8772/ --json
{
  "url": "http://127.0.0.1:8772/",
  "status": 200,
  "hasil": [
    {
      "nama": "Strict-Transport-Security",
      "ada": true,
      "nilai": "max-age=31536000; includeSubDomains",
      "status": "baik",
      "saran": "Sudah bagus: max-age minimal 1 tahun + includeSubDomains."
    },
    {
      "nama": "Content-Security-Policy",
      "ada": true,
      "nilai": "default-src 'self'",
      "status": "baik",
      "saran": "Sudah bagus: ada dan tanpa 'unsafe-inline'/'unsafe-eval'."
    },
    {
      "nama": "X-Content-Type-Options",
      "ada": true,
      "nilai": "nosniff",
      "status": "baik",
      "saran": "Sudah bagus: nosniff mencegah browser menebak tipe konten."
    },
    {
      "nama": "X-Frame-Options",
      "ada": true,
      "nilai": "DENY",
      "status": "baik",
      "saran": "Sudah bagus: situs tidak bisa dibingkai sembarangan."
    },
    {
      "nama": "Referrer-Policy",
      "ada": true,
      "nilai": "strict-origin-when-cross-origin",
      "status": "baik",
      "saran": "Sudah bagus: URL sensitif tidak bocor ke situs lain."
    },
    {
      "nama": "Permissions-Policy",
      "ada": true,
      "nilai": "camera=(), microphone=()",
      "status": "baik",
      "saran": "Sudah bagus: ada kebijakan izin fitur browser."
    }
  ],
  "cookie": [
    {
      "nama": "Cookie: sesi",
      "ada": true,
      "nilai": "sesi=abc; Secure; HttpOnly; SameSite=Lax",
      "status": "baik",
      "saran": "Sudah bagus: Secure, HttpOnly, SameSite=Lax terpasang."
    }
  ],
  "sertifikat": {
    "nama": "Sertifikat TLS",
    "ada": false,
    "nilai": null,
    "status": "tidak-ada",
    "saran": "Tidak berlaku — situs bukan HTTPS.",
    "sisa_hari": null,
    "kedaluwarsa": null
  },
  "ringkasan": {
    "baik": 7,
    "lemah": 0,
    "tidak-ada": 0,
    "total": 7
  },
  "skor": 100,
  "grade": "A"
}
```

## Cek sertifikat TLS

Untuk situs `https`, CekHeader juga membaca tanggal kedaluwarsa
sertifikat TLS-nya (jabat tangan terpisah, sertifikat hanya dibaca
bukan dipercaya):

- BAIK bila sisa masa berlaku lebih dari 30 hari
- LEMAH bila sisa 30 hari atau kurang, atau sudah kedaluwarsa
- Situs `http` tidak punya sertifikat: ditulis "tidak berlaku —
  bukan HTTPS" dan tidak dihitung ke ringkasan

Contoh github.com di atas: `berlaku sampai 4096-01-01 (sisa 755712
hari)` — BAIK. Catatan jujur: angka itu adalah sertifikat yang
disajikan jaringan tempat perintah dijalankan. Di mesin yang
internetnya lewat proxy pencegat TLS (seperti VM tempat contoh ini
dijalankan), sertifikat yang terbaca adalah sertifikat proxy
tersebut, bukan sertifikat asli github.com — jalur bacanya sama,
tapi tanggalnya milik proxy. Di jaringan biasa, yang terbaca adalah
sertifikat asli situsnya.

## Banyak URL dari berkas

Satu berkas, satu URL per baris; baris kosong dan baris yang diawali
`#` dilewati. Satu situs gagal tidak menghentikan pindai situs lain.

```sh
$ cat situs.txt
# Daftar situs untuk dipindai
https://github.com

https://example.com

$ python3 -m cekheader --dari-berkas situs.txt
https://github.com — skor 75/100 (Grade B) — 7 baik, 2 lemah, 1 tidak ada
https://example.com — skor 0/100 (Grade E) — 1 baik, 0 lemah, 6 tidak ada
```

Kode keluar `1` (ada temuan, semua situs terambil). Dengan `--json`,
keluarannya satu array JSON berisi satu objek hasil per situs; situs
yang gagal tampil sebagai `{"url": ..., "gagal": true, "alasan": ...}`
dan kode keluarnya `2`.

## Header yang diperiksa

| Header | BAIK bila | Kenapa penting |
| --- | --- | --- |
| Strict-Transport-Security (HSTS) | `max-age` ≥ 31536000 (1 tahun) + `includeSubDomains` | Memaksa HTTPS, cegah downgrade ke HTTP |
| Content-Security-Policy (CSP) | Ada, tanpa `unsafe-inline`/`unsafe-eval` | Membatasi sumber skrip/gambar, cegah XSS |
| X-Content-Type-Options | `nosniff` | Cegah browser menebak tipe konten |
| X-Frame-Options | `DENY` atau `SAMEORIGIN` | Cegah situs dibingkai (clickjacking) |
| Referrer-Policy | `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`, atau `no-referrer-when-downgrade` (bila ada beberapa nilai dipisah koma, nilai terakhir yang menentukan — sesuai spesifikasi browser) | Cegah URL sensitif bocor ke situs lain |
| Permissions-Policy | Ada | Mematikan fitur browser yang tidak dipakai (kamera, mikrofon, ...) |

Cookie (`Set-Cookie`) juga diperiksa per cookie: `Secure` wajib bila
situs memakai HTTPS, `HttpOnly` wajib, dan `SameSite` harus `Lax`
atau `Strict`. Bila situs tidak mengirim cookie sama sekali, itu
ditulis "tidak ada cookie" — bukan kegagalan.

Sertifikat TLS ikut dihitung di ringkasan untuk situs `https`
(lihat di atas), tapi tidak masuk skor.

## Skor dan grade

Skor 0–100 dihitung dari 6 header (cookie dan sertifikat tidak
masuk skor). HSTS dan CSP berbobot 2x karena paling berdampak;
header lain berbobot 1x. Status `baik` = bobot penuh, `lemah` =
setengah bobot, `tidak-ada` = 0. Grade: A ≥ 90, B ≥ 75, C ≥ 60,
D ≥ 40, E di bawah 40.

## Menjalankan test

```sh
python3 -m unittest discover -s tests
```

65 test, semuanya lolos. Test memakai server HTTP/HTTPS lokal
(`http.server` di `127.0.0.1`, port acak; sertifikat self-signed
dibuat dengan openssl) sehingga tidak butuh internet: pemeriksaan
tiap header (baik/lemah/tidak-ada, termasuk Referrer-Policy
multi-nilai), pengambilan header (lengkap/sebagian, URL tanpa
skema, situs tak ada, HTTP 404 tetap mengembalikan header),
sertifikat TLS (sisa hari benar, ambang 30 hari, kedaluwarsa,
gagal baca), mode `--json` (JSON ter-parse, ringkasan + skor
cocok, exit 0/1/2), `--dari-berkas` (komentar + baris kosong,
satu URL gagal tetap lanjut, array JSON, exit 0/1/2), dan CLI
end-to-end (exit 0/1/2, `--version`, `--batas-waktu 0`).

## Rencana

- [x] Day-1 (v0.1.0): ambil header HTTP, periksa 6 header keamanan, skor 0–100 + grade, periksa flag cookie, unit test, README
- [x] Day-2 (v0.2.0): mode `--json` (keluaran mesin), cek masa berlaku sertifikat TLS, periksa banyak URL sekaligus dari berkas, perbaikan Referrer-Policy multi-nilai, unit test fitur Day-2, README

Ide lanjutan (belum dijadwalkan — proyek dinyatakan selesai di
v0.2.0; bila dilanjutkan suatu hari, ini calon Day-3):

- Simpan riwayat pemindaian (mis. berkas JSON lokal per situs)
- Bandingkan skor antar waktu ("skor turun dari 75 ke 62 sejak kemarin")
- Mode watch: pindai berkala dan beri tahu bila skor berubah

## Lisensi

MIT — lihat `LICENSE`.
