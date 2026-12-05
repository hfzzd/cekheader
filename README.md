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
cekheader URL [--batas-waktu N] [--version]
```

| Perintah | Arti |
| --- | --- |
| `cekheader https://contoh.id` | Periksa header keamanan situs tersebut |
| `cekheader contoh.id` | URL tanpa skema otomatis dianggap `https://` |
| `cekheader URL --batas-waktu 5` | Batas waktu mengambil situs 5 detik (bawaan: 10) |
| `cekheader --version` | Tampilkan versi |

Kode keluar: `0` = semua pemeriksaan baik; `1` = ada yang lemah
atau tidak ada; `2` = situs tidak bisa diambil atau argumen tidak
valid.

## Contoh keluaran

### Situs dengan semua header baik (server lokal, 5 Des 2026)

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

Ringkasan: 7 baik, 0 lemah, 0 tidak ada (dari 7 pemeriksaan)
Skor keamanan: 100/100 (Grade A)
```

### Situs publik (github.com, 5 Des 2026)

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
[LEMAH] Referrer-Policy
        Nilai : origin-when-cross-origin, strict-origin-when-cross-origin
        Saran : Pakai strict-origin-when-cross-origin atau no-referrer.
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

Ringkasan: 5 baik, 3 lemah, 1 tidak ada (dari 9 pemeriksaan)
Skor keamanan: 69/100 (Grade C)
```

## Header yang diperiksa

| Header | BAIK bila | Kenapa penting |
| --- | --- | --- |
| Strict-Transport-Security (HSTS) | `max-age` ≥ 31536000 (1 tahun) + `includeSubDomains` | Memaksa HTTPS, cegah downgrade ke HTTP |
| Content-Security-Policy (CSP) | Ada, tanpa `unsafe-inline`/`unsafe-eval` | Membatasi sumber skrip/gambar, cegah XSS |
| X-Content-Type-Options | `nosniff` | Cegah browser menebak tipe konten |
| X-Frame-Options | `DENY` atau `SAMEORIGIN` | Cegah situs dibingkai (clickjacking) |
| Referrer-Policy | `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`, atau `no-referrer-when-downgrade` | Cegah URL sensitif bocor ke situs lain |
| Permissions-Policy | Ada | Mematikan fitur browser yang tidak dipakai (kamera, mikrofon, ...) |

Cookie (`Set-Cookie`) juga diperiksa per cookie: `Secure` wajib bila
situs memakai HTTPS, `HttpOnly` wajib, dan `SameSite` harus `Lax`
atau `Strict`. Bila situs tidak mengirim cookie sama sekali, itu
ditulis "tidak ada cookie" — bukan kegagalan.

## Skor dan grade

Skor 0–100 dihitung dari 6 header (cookie tidak masuk skor).
HSTS dan CSP berbobot 2x karena paling berdampak; header lain
berbobot 1x. Status `baik` = bobot penuh, `lemah` = setengah bobot,
`tidak-ada` = 0. Grade: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, E di bawah 40.

## Menjalankan test

```sh
python3 -m unittest discover -s tests
```

41 test, semuanya lolos. Test memakai server HTTP lokal
(`http.server` di `127.0.0.1`, port acak) sehingga tidak butuh
internet: pemeriksaan tiap header (baik/lemah/tidak-ada),
pengambilan header (lengkap/sebagian, URL tanpa skema, situs tak
ada, HTTP 404 tetap mengembalikan header), dan CLI end-to-end
(exit 0/1/2, `--version`, `--batas-waktu 0`).

## Rencana

- [x] Day-1 (v0.1.0): ambil header HTTP, periksa 6 header keamanan, skor 0–100 + grade, periksa flag cookie, unit test, README
- [ ] Day-2: mode `--json` (keluaran mesin), cek masa berlaku sertifikat TLS, periksa banyak URL sekaligus dari berkas

## Lisensi

MIT — lihat `LICENSE`.
