# Security Assessment & Testing — CampusEvent

## Security audit matrix

| No | Asset | Threat | Vulnerability awal | Risk | Security control | Status |
|---|---|---|---|---|---|---|
| 1 | Akun | Credential theft / brute force | Password plaintext/lemah, login tanpa batas percobaan atau verifikasi keamanan | High | Werkzeug password hash, kebijakan password minimal 8 karakter (huruf+angka), Kode Keamanan (Captcha SVG), lockout 5x gagal / 60 detik (`429`) | Diterapkan |
| 2 | Halaman admin & fitur role | Privilege abuse | Semua user dapat mengelola data atau mengakses endpoint role lain | High | RBAC ketat via `@role_required` & `@admin_required` (`403` pada `/admin`, `/admin/registrations`, `/events/new`, dll.) + validasi sesi DB | Diterapkan |
| 3 | Source code | Secret leakage | Secret ditulis langsung dalam kode | High | Environment variable (`.env`); `.env` masuk `.gitignore` dan `.dockerignore` | Diterapkan |
| 4 | Container | Privilege escalation | Container berjalan sebagai root | Medium | Docker `USER appuser`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true` | Diterapkan |
| 5 | Form & sesi | CSRF & session hijack | POST tanpa validasi token / asal request, cookie terbuka | Medium | Token CSRF wajib + `secrets.compare_digest`, cek header `Origin`, rotasi token saat login, cookie `HttpOnly` & `SameSite=Lax` | Diterapkan |
| 6 | Database | SQL injection | Input digabung ke query | High | Query parameterized dengan `?` + constraint SQLite | Diterapkan |

## Minimal 7 pengujian keamanan
1. Login benar: kredensial admin/user yang valid → dashboard (`200`).
2. Password salah: login ditolak (`401`) dan dicatat di `audit_log`.
3. Brute force: salah password 5x berturut-turut → akun/IP terkunci 60 detik (`429`).
4. RBAC: login sebagai `user` lalu buka `/admin` atau `/admin/registrations` atau `/events/new` → HTTP `403`, dan `admin` tidak bisa `POST /events/<id>/register` (`403`).
5. Secret: pastikan `.env` tidak ada di `/app` dalam container dan password tidak di-hard-code di `app.py`.
6. Container: `docker exec campusevent-app whoami` → hasil `appuser`, bukan `root`.
7. CSRF: `POST` tanpa token atau `Origin` berbeda → HTTP `400`.
8. SQL injection dasar: karakter kutip pada username login tetap ditolak (`401`) tanpa error SQL.

## Perintah bukti
```powershell
docker compose up --build -d
docker images
docker ps
docker exec campusevent-app whoami
docker logs campusevent-app
```

## Zero Trust mini analysis
- **Authentication**: Semua halaman utama wajib login, disertai pembatasan brute-force dan verifikasi keberadaan user di database pada setiap request.
- **Authorization**: Role diverifikasi di sisi server pada setiap route sensitif melalui `@role_required`.
- **Least privilege**: `user` hanya melihat dan mendaftar/membatalkan pendaftaran event; `admin` mengelola event, akun, dan audit log; container berjalan non-root tanpa capability.
- **Verification**: Setiap request `POST`/`PUT`/`PATCH`/`DELETE` diverifikasi token CSRF dan `Origin`-nya, serta seluruh input divalidasi di server.
- **Monitoring/logging**: Tabel `audit_log` dan `docker logs campusevent-app` mencatat login berhasil/gagal, lockout, penolakan CSRF, akses ditolak (`403`), serta perubahan data.
