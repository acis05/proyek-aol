# ACA-AOL Project Importer

Import master **Project / Proyek** dari Excel ke Accurate Online.

- Endpoint Accurate: `POST /api/project/bulk-save.do`
- Scope OAuth: `project_save`
- Maksimal 1.000 Project per sekali upload/import
- API Accurate tetap maksimal 100 Project per request; aplikasi otomatis membagi menjadi batch 100
- Satu baris Excel = satu Project
- `NAME` wajib; `NO`, `DESCRIPTION`, `STARTDATE`, `FINISHDATE`, `BRANCHID`, `SUSPENDED`, `ID` opsional
- `ID` dapat diisi untuk update Project yang sudah ada

## Railway
Start command:

```bash
gunicorn app:app --bind 0.0.0.0:$PORT --timeout 120
```

Variables minimum:

```env
SECRET_KEY=...
ADMIN_EMAIL=admin@aca-aol.id
ADMIN_PASSWORD=...
AO_CLIENT_ID=...
AO_CLIENT_SECRET=...
AO_REDIRECT_URI=https://DOMAIN/oauth/callback
AO_SCOPE=project_save
AO_PROJECT_SAVE_PATH=/api/project/bulk-save.do
MAX_IMPORT_PROJECTS=1000
```

Jika Admin Panel dipakai untuk mengubah lisensi secara permanen di Railway, pasang Railway Volume ke `/data`, lalu set:

```env
LICENSE_FILE=/data/licenses.json
TOKENS_FILE=/data/tokens.json
```

Halaman Admin: `/admin`

Default login aplikasi: `demo@aca-aol.id` / `1234`.


## v3 Error Detail
Jika Accurate mengembalikan HTTP 200 tetapi isi respons menyatakan gagal, aplikasi sekarang menampilkan batch gagal dan response asli Accurate, bukan hanya `HTTP 200`.

## v4 Railway Build Fix
- `runtime.txt` dihapus agar Railpack memilih versi Python yang tersedia/didukung otomatis.
- Tidak perlu menambahkan `MISE_PYTHON_GITHUB_ATTESTATIONS=false`.
- Start command tetap: `gunicorn app:app --bind 0.0.0.0:$PORT --timeout 120`

## v5 Railway Python Fix
`runtime.txt` sengaja disertakan dengan Python 3.12.12 agar file lama `runtime.txt` 3.13.1 di repository ikut tertimpa ketika source diperbarui.
