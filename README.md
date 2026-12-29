# CampusEvent — Sistem Informasi Event Kampus

Aplikasi tema **Sistem Event Kampus** (pilihan tema nomor 4 pada instruksi tugas). Dibuat dengan Python, Flask, SQLite, HTML/CSS, dan Docker.

## Fitur
- Login/logout, dashboard statistik, daftar event.
- Admin: tambah, edit, hapus event dan melihat peserta.
- User: melihat dan mendaftar event.
- RBAC dua role: `admin` dan `user`.
- Password hash, CSRF token, session cookie HttpOnly/SameSite, security headers, validasi input, query parameterized.
- SQLite disimpan dalam Docker volume.

## Jalankan dengan Docker (disarankan)
1. Jalankan Docker Desktop.
2. Di PowerShell pada folder project:
   `Copy-Item .env.example .env`
3. Edit `.env`. Ganti `SECRET_KEY` dengan string acak panjang dan ganti `ADMIN_PASSWORD` dengan password kuat milikmu. Jangan bagikan file `.env`.
4. Jalankan: `docker compose up --build -d`
5. Buka `http://localhost:5001`.
6. Login dengan username/password admin dari `.env`.
7. Periksa container: `docker ps`; image: `docker images`.
8. Stop: `docker compose down`.

## Membuat akun USER
`docker exec -it campusevent-app flask --app app create-user --username mahasiswa --role user`
Masukkan password saat diminta.

## Menjalankan lokal tanpa Docker (opsional)
Buat venv, `pip install -r requirements.txt`, atur environment variable `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, lalu:
`flask --app app run --host 127.0.0.1 --port 5000`

## Struktur
`app.py`, `requirements.txt`, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example`, `templates/`, `static/`, `SECURITY.md`.

Untuk praktikum lokal; belum ditujukan untuk produksi. Gunakan HTTPS dan `COOKIE_SECURE=true` jika kelak dipasang di server HTTPS.
