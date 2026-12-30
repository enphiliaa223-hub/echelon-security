# Kebijakan & Model Keamanan ECHELON SECURITY

## 1. Tujuan

Echelon adalah alat asesmen defensif yang membantu pengguna berwenang mengumpulkan bukti, memvalidasi temuan, dan menyusun laporan. Echelon **bukan** alat eksploitasi dan tidak boleh dipakai tanpa izin.

## 2. Model Otorisasi

- Sebuah target hanya boleh dianalisis bila tercantum di konteks otorisasi berstatus `active`, dalam rentang waktu berlaku, dan aktivitas yang diminta ada di `scope.activities` tanpa dikecualikan.
- Konteks otorisasi memuat `target_owner`, `approved_by`, `basis` (`owned`, `explicit_written`, `local_lab`, `bug_bounty`), dan `reference`. `explicit_written` dan `bug_bounty` mewajibkan referensi.
- Target di luar scope, konteks `pending`/`revoked`, atau aktivitas terlarang → job `denied`; tidak ada analisis atau eksekusi tool, dan percobaan dicatat di audit.
- Target di luar scope juga ditolak ulang di lapisan eksekusi sebelum setiap tool dijalankan (tidak hanya sekali di awal).
- Tag operasi berbahaya diblokir permanen (`PROHIBITED_OPERATIONS`).

### Batasan penting

Otorisasi Echelon adalah kontrol teknis lokal, **bukan** verifikasi hukum. Pengguna tetap bertanggung jawab memastikan dasar hukum/izin yang sah sebelum menguji sistem. Jangan mengisi `approved_by`/`reference` dengan data fiktif.

## 3. Batas Kemampuan yang Disengaja

Echelon tidak menyediakan dan tidak akan menyediakan: eksploitasi otonom, pencurian kredensial, cracking password, brute force, persistence, evasion/stealth, penghapusan data, DoS, eksfiltrasi, lateral movement, reverse shell, payload delivery, atau akses tidak sah. Perintah tool bersifat tetap dan non-destruktif; tidak ada shell bebas.

## 4. Kontrol Teknis

| Kontrol | Implementasi |
|---|---|
| Approval manusia wajib | `Config::validate` menolak `require_human_approval=false`; eksekusi tool butuh `human_approved` |
| Tanpa instalasi otomatis | `allow_auto_install=true` ditolak; tidak ada kode instalasi |
| Active testing off by default | `allow_active_testing=false`; aktivitas aktif ditolak di execution engine |
| Fixed argv, no shell | `build_command` per adapter; `validate_target_arg` menolak `-` di depan dan karakter kontrol |
| Timeout | `max_tool_runtime_secs` (1–3600), proses di-kill bila lewat |
| Redaksi rahasia | `gitleaks` dan `source_code` membuang nilai rahasia sebelum menyimpan temuan |
| Audit tamper-evident | SHA-256 hash chain; verifikasi saat buka dan via `audit verify`; gagal tertutup |
| Integritas bukti | Hash konten SHA-256 + digest bundle deterministik; `validate <job>` mendeteksi perubahan |
| Path traversal guard | `Archive::safe_id` menolak id yang keluar dari direktori arsip |
| Tanpa pengiriman eksternal | Disclosure hanya draft; tidak ada klien email/HTTP di kode |

## 5. Yang Belum Menjadi Kontrol Kuat

- Log audit bersifat lokal. Penyerang dengan akses tulis penuh ke filesystem dapat menghapus/mengganti seluruh file log; hash chain mendeteksi perubahan parsial, bukan penghapusan total file. Untuk jaminan lebih kuat, salin/anchor log ke penyimpanan terpisah atau notarisasi hash secara berkala (belum diotomatiskan).
- File arsip job dan konteks otorisasi tidak dienkripsi dan tidak ditandatangani secara kriptografis (selain hash konten bukti dan hash chain audit).
- `data_retention.days` belum ditegakkan otomatis.
- `max_concurrency` belum dipakai untuk eksekusi paralel.
- Tool eksternal dijalankan sebagai proses anak dengan hak akses pengguna yang sama; Echelon tidak melakukan sandbox OS.
- Konten target (header, spesifikasi, source) diperlakukan sebagai data, bukan instruksi. Binary `echelon` tidak memiliki LLM di dalam loop; LLM hanya ada di host AI (OpenCode/OpenBot/host lain) yang memanggil CLI. Skill dan instruksi agent (`integrations/`) adalah panduan untuk host tersebut, bukan lapisan keamanan: host AI dapat dipengaruhi prompt injection dari konten yang dibacanya, tetapi ia tetap tidak dapat melewati gerbang otorisasi/policy di binary. Jangan menuliskan rahasia ke prompt agent, dan tinjau pengaturan izin shell/edit host Anda.
- Instalasi adapter AI menulis ke lokasi yang dapat diakses pengguna (`~/.agents/skills/echelon-*` untuk OpenBot/kompatibilitas OpenCode, `.opencode/` proyek untuk OpenCode). Hanya folder `echelon-*` yang dibuat/diganti; skill lain tidak disentuh. Tinjau isi skill sebelum memasangnya di lingkungan bersama.

## 6. Pelaporan Kerentanan pada Echelon

Jika Anda menemukan kelemahan pada Echelon (mis. bypass gerbang otorisasi/policy, bypass validasi bukti, atau kebocoran rahasia ke arsip/laporan), jangan membuka isu publik yang memuat detail eksploitasi. Laporkan secara privat ke pemelihara proyek dengan: versi/commit, langkah reproduksi minimal, dampak, dan bukti. Belum ada alamat keamanan resmi yang dipublikasikan; gunakan kanal privat pemilik repositori.

## 7. Responsible Disclosure oleh Pengguna

Laporan `bounty` dan `disclosure` hanya draft. Sebelum mengirim manual: verifikasi ulang cakupan program, hapus data sensitif yang tidak perlu, pastikan temuan `Confirmed`/`Likely` benar, dan ikuti kebijakan program penerima.
