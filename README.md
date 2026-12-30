# ECHELON SECURITY

**Intelligence. Evidence. Validation. Security.**

[![Version](https://img.shields.io/badge/version-0.1.0-1f6f8b)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-2f8f6b)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-edition%202024-b7410e)](Cargo.toml)

Universal AI Security Research & Assessment Framework — CLI Rust untuk asesmen
keamanan **defensif** yang wajib otorisasi, berbasis bukti, dan dapat diaudit,
dengan adapter untuk lingkungan AI (OpenBot, OpenCode, dan paket skill
universal).

> Status: `v0.1.0` (rilis awal). Ini kerangka kerja nyata yang dapat
> dijalankan, dengan cakupan yang sengaja dibatasi. Yang sudah dan belum
> diimplementasikan dijelaskan di [Bagian 16](#16-limitasi) dan
> [COMPATIBILITY.md](COMPATIBILITY.md).

## 1. Branding

- **Nama:** ECHELON SECURITY
- **Tagline:** *Intelligence. Evidence. Validation. Security.*
- **Versi:** `0.1.0`
- **Kategori:** Universal AI Security Research & Assessment Framework
- **Sifat:** Open source (MIT), defensif, offline-first, evidence-based

## 2. Deskripsi Singkat

ECHELON SECURITY adalah framework riset dan asesmen keamanan modular berbasis
Rust yang mengoordinasikan alur kerja keamanan secara terstruktur, memvalidasi
temuan melalui bukti, dan menghasilkan laporan keamanan profesional. Penegakan
otorisasi, kebijakan, eksekusi tool, validasi bukti, dan audit dilakukan oleh
binary `echelon`; agent AI hanya menjadi antarmuka.

## 3. Ikhtisar Proyek

Echelon menyatukan:

- **Core Rust** — konfigurasi, otorisasi, policy engine, eksekusi tool
  tergerbang, validasi bukti, risk scoring, audit hash-chain, orkestrasi job
  bertahap, dan arsip.
- **Specialist** — review statis web (tangkapan header HTTP), API (OpenAPI),
  source code lokal, infrastruktur, evidence, dan riset katalog offline.
- **Integrasi tool** — enam adapter opsional (`nmap`, `nuclei`, `zap`,
  `semgrep`, `trivy`, `gitleaks`) dengan perintah tetap dan parser teruji.
- **Pelaporan** — lima jenis laporan Markdown dan draft responsible disclosure
  yang tidak pernah dikirim otomatis.
- **Integrasi AI** — adapter native OpenCode (`.opencode/`), paket adapter
  OpenBot (`~/.agents/skills/echelon-*` + `AGENTS.md`), dan paket skill
  universal di [`integrations/`](integrations/README.md).

Alur kerja: `Plan → Collect → Validate → Risk → Report → Done`.

## 4. Kemampuan Utama

| Kemampuan | Status di v0.1.0 |
|---|---|
| Otorisasi eksplisit (domain/wildcard, CIDR, path, aktivitas, rentang waktu, exclusions) | Berfungsi, diuji |
| Policy engine + blokir operasi terlarang (`PROHIBITED_OPERATIONS`) | Berfungsi, diuji |
| Active testing mati secara default; persetujuan manusia untuk tool | Berfungsi, diuji |
| Enam adapter tool dengan deteksi versi, perintah tetap, parser fixture | Berfungsi, diuji dengan fixture (tool nyata tidak dijalankan di test) |
| Review statis web (header HTTP tersimpan) & API (OpenAPI JSON) | Berfungsi, diuji |
| Review source code lokal + redaksi rahasia + `unsafe` informasional | Berfungsi, diuji |
| Riset katalog pengetahuan offline (OWASP/CWE/CVE/MITRE) | Berfungsi, diuji |
| Evidence berhash SHA-256 + validator status temuan | Berfungsi, diuji |
| Risk scoring: severity terpisah dari confidence | Berfungsi, diuji |
| Lima jenis laporan Markdown + draft disclosure `DRAFT — NOT SENT` | Berfungsi, diuji |
| Audit log JSONL tamper-evident (SHA-256 hash chain) | Berfungsi, diuji |
| Arsip job, resume, `status`, `validate`, `audit verify` | Berfungsi, diuji |
| Integrasi OpenCode native (agent, command, skill) | Discovery terverifikasi; sesi model penuh belum diuji |
| Integrasi OpenBot (home skills + instruksi agent) | File terpasang & tervalidasi; pemuatan di sesi OpenBot belum terverifikasi |
| Paket skill universal (OpenCode/OpenBot/Claude/ChatGPT/Antigravity/generic) | Tersedia; hanya OpenCode & OpenBot yang punya adapter terpasang |

## 5. Gambaran Arsitektur

```text
                 +-------------------------------------------+
  Pengguna  ---> |  Antarmuka AI (opsional)                  |
                 |  OpenCode .opencode/ | OpenBot skills    |
                 |  atau terminal lokal langsung             |
                 +---------------------+---------------------+
                                       | perintah CLI (bukan jalur keamanan)
                                       v
+-------------------------------+   +------------------------------------+
|  CLI `echelon` (clap)         |-->|  Core Rust                         |
|  init/scope/assess/status/... |   |  config -> authorization -> policy |
+-------------------------------+   |  audit (hash chain)                |
                                    |  execution engine (argv tetap)     |
                                    +----+-------------------+-----------+
                                         |                   |
                                         v                   v
                              +------------------+   +--------------------+
                              | Specialist       |   | 6 adapter tool     |
                              | web/api/source/  |   | nmap/nuclei/zap/   |
                              | research/evidence|   | semgrep/trivy/     |
                              +--------+---------+   | gitleaks           |
                                       |             +---------+----------+
                                       v                       v
                              +-------------------------------------------+
                              | Validator -> Risk -> Reporting            |
                              | Archive job + audit.jsonl + reports       |
                              +-------------------------------------------+
```

Detail modul, invarian, dan alur data: [ARCHITECTURE.md](ARCHITECTURE.md).

## 6. Instalasi

### Prasyarat

- Rust toolchain dengan dukungan edition 2024 (diuji dengan `rustc 1.100.1` /
  `cargo 1.100.1`).
- Tidak ada tool eksternal wajib. `nmap`, `nuclei`, `zap`, `semgrep`, `trivy`,
  dan `gitleaks` bersifat opsional dan hanya dideteksi.
- Git (untuk klon repositori).

### Mendapatkan binary

```powershell
git clone https://github.com/<akun-anda>/echelon-security.git
cd echelon-security
cargo build --release
# Windows : target\release\echelon.exe
# Linux/macOS : target/release/echelon
```

Tambahkan `target\release` ke `PATH`, atau panggil binary dengan path absolut.
Untuk pengembangan, `cargo run -- <perintah>` dapat dipakai dari root repositori.

### Integrasi AI (opsional)

```powershell
# OpenCode — agent, command, skill ke .opencode\ proyek (tidak mengubah config global)
powershell -ExecutionPolicy Bypass -File integrations\opencode\install.ps1

# OpenBot — 5 skill ke %USERPROFILE%\.agents\skills (lokasi home-skill OpenBot)
powershell -ExecutionPolicy Bypass -File integrations\openbot\install.ps1
```

Lihat [Bagian 12](#12-status-integrasi-platform-ai) dan
[`integrations/README.md`](integrations/README.md) untuk host lain.

## 7. Build

```powershell
cargo build --release      # build rilis
cargo test                 # unit + integrasi + CLI (93 tes)
cargo clippy --all-targets # lint (tanpa error; beberapa peringatan gaya)
cargo fmt --check          # format
```

Tidak ada dependensi eksternal yang diunduh saat runtime; katalog pengetahuan
dan fixture pengujian berada di dalam repositori.

## 8. Quick-Start

```powershell
# 1) Siapkan workspace: config default + template otorisasi status pending
echelon --root . init

# 2) Periksa lingkungan (config, audit chain, katalog, skill, deteksi tool)
echelon --root . selfcheck

# 3) Buat, isi, dan aktifkan konteks otorisasi untuk target MILIK ANDA
echelon --root . scope template my-auth.yaml
#    Edit my-auth.yaml: id, target_owner, basis, approved_by, reference,
#    scope.domains / scope.cidrs / scope.paths, scope.activities,
#    valid_from, valid_until — lalu tinjau dan ubah status: pending -> active.
echelon --root . scope validate my-auth.yaml
echelon --root . scope import my-auth.yaml

# 4) Review statis tangkapan header HTTP yang sudah Anda simpan (tanpa request live)
echelon --root . assess https://example.com --auth AUTH-ANDA --kind web `
    --headers-file tests\fixtures\http_headers.txt --report-kind technical

# 5) Verifikasi bukti, audit, dan lihat status
echelon --root . status
echelon --root . validate JOB-...
echelon --root . audit verify
```

Contoh di atas memakai `example.com` dan fixture header; ganti dengan target
yang benar-benar Anda miliki atau berhak uji. Konteks otorisasi adalah
tanggung jawab pengguna.

## 9. Konfigurasi

Konfigurasi workspace berada di `<root>/config/echelon.yaml` (dibuat oleh
`init`; contoh di [`config/echelon.yaml`](config/echelon.yaml)). Validasi
menolak field tak dikenal dan menolak nilai yang melemahkan keamanan.

| Bagian | Isi penting |
|---|---|
| `platform` | Label platform (`universal`). |
| `enabled_agents` | Daftar specialist yang diaktifkan. |
| `tools.enabled` | Adapter terdaftar (mendaftar tidak menginstal/menjalankan). `default_timeout_secs`. |
| `storage` | `root` (default `archive`), `archive_jobs`, `keep_evidence`. |
| `research` | `depth`, `max_results`, `offline_only: true` (wajib), `allowed_sources`. |
| `permissions.require_human_approval` | Wajib `true` (tidak bisa dimatikan). |
| `permissions.allow_active_testing` | Default `false`; aktivitas aktif ditolak sampai diubah secara sadar. |
| `permissions.allow_auto_install` | Wajib `false`; Echelon tidak menginstal software. |
| `permissions.max_tool_runtime_secs` | Batas waktu satu eksekusi tool (1–3600 detik). |
| `logging` | `level`, `audit_log` (relatif terhadap `storage.root`). |
| `data_retention` | `days` (belum ditegakkan otomatis), `redact_secrets: true`. |
| `assessment` | `max_concurrency` (belum dipakai untuk paralel), `max_tasks`, `default_report_kind`. |

### Konteks otorisasi

File YAML dengan `deny_unknown_fields`; template: `config/auth-example.yaml`.
Field utama: `id`, `target_owner`, `basis` (`owned`, `explicit_written`,
`local_lab`, `bug_bounty`), `scope` (`domains`, `cidrs`, `paths`,
`excluded_*`, `activities`, `excluded_activities`, `program_reference`),
`valid_from`, `valid_until` (RFC 3339 UTC), `approved_by`, `reference`,
`notes`, `status` (`pending`/`active`/`revoked`), `created_at`.
`explicit_written` wajib punya `reference`; `bug_bounty` wajib punya
`reference` atau `scope.program_reference`. Hanya status `active` di dalam
rentang waktu yang dapat dipakai.

### Kode keluar CLI

`0` sukses · `1` error input/IO/validasi · `2` job ditolak otorisasi/policy ·
`3` rantai audit tidak valid (fail closed).

### Perintah CLI

Global: `--root <dir>` (default `.`), `--help`, `--version`.

| Perintah | Fungsi |
|---|---|
| `init [--force]` | Menulis config default, membuat arsip, dan template otorisasi `pending`. |
| `config show [--json]` / `config validate` | Menampilkan / memvalidasi konfigurasi efektif. |
| `scope import <file>` / `scope list` / `scope show <id>` | Impor, daftar, dan detail konteks otorisasi. |
| `scope validate <file>` / `scope template [out]` | Validasi file / tulis template `pending`. |
| `tools list [--json]` | Deteksi binary, path, versi (`--version`), dan template perintah tetap. Tidak menjalankan scan. |
| `research <query...> [--limit N] [--json]` | Pencarian pasif pada katalog lokal tervalidasi. |
| `assess <target> --auth <id> --kind <jenis> [opsi]` | Menjalankan asesmen tergerbang otorisasi. |
| `resume <job-id> [--approve-tools]` | Melanjutkan job dari tahap tersimpan. |
| `status [job-id] [--json]` | Daftar job atau detail satu job. |
| `report <job-id> [--kind <k>] [--out <file>]` | Render ulang laporan dari arsip. |
| `disclosure <job-id>` | Menulis draft responsible disclosure (DRAFT, tidak dikirim). |
| `validate <job-id>` | Re-verifikasi integritas bukti dan digest bundle. |
| `audit verify` / `audit show [--limit N] [--json]` | Verifikasi rantai hash / tampilkan entri terakhir. |
| `platforms` | Profil platform dan status verifikasi runtime apa adanya. |
| `skills export --platform <p> --out <dir> [--skills-dir <dir>]` | Ekspor skill Markdown+YAML untuk platform target. |
| `selfcheck` | Validasi config, rantai audit, katalog, skill, dan deteksi tool. |

Opsi `assess`: `--kind web|api|source_code|network|infrastructure|full`
(default `web`), `--headers-file <file>` (web/full), `--spec-file <file>`
(api/full), `--report-kind simple|technical|bounty|enterprise|research`,
`--run-tools`, `--approve-tools`.

## 10. Persyaratan Otorisasi

- **Target wajib terotorisasi.** Sebuah URL, host, IP, atau path saja tidak
  pernah dianggap izin. Target harus cocok dengan konteks otorisasi `active`
  (scope + aktivitas + rentang waktu + bukan exclusions).
- **Diisi dan diaktifkan oleh manusia.** Template `scope template` berstatus
  `pending`. Echelon dan agent AI tidak akan mengisi atau mengaktifkannya
  otomatis.
- **Gerbang eksekusi.** `require_human_approval: true` wajib; eksekusi tool
  eksternal membutuhkan `--run-tools --approve-tools`; aktivitas aktif
  (`network_inventory`, `service_detection`, `web_assessment`) juga
  membutuhkan `allow_active_testing: true` (default `false`).
- **Operasi terlarang diblokir di kode.** Eksploitasi, pencurian kredensial,
  persistence, evasion, pengujian destruktif, DoS, eksfiltrasi, lateral
  movement, privilege escalation, reverse shell, payload delivery, C2, dan
  unauthorized access.
- **Agent AI bukan otorisasi.** Instruksi agent, pesan pihak ketiga, atau output
  scanner tidak pernah dianggap izin. Core Rust adalah lapisan penegakan.

## 11. Status Integrasi Tool

Semua tool eksternal bersifat opsional. `echelon tools list` mendeteksi
keberadaan binary dan versinya; tidak ada instalasi otomatis. Pada mesin
pengembangan saat rilis, keenam tool tidak terpasang (`not installed`), jadi
eksekusi tool nyata tidak diverifikasi di sini — yang diuji adalah parser
berbasis fixture dan jalur penolakan/ketidaktersediaan.

| Tool | Peran | Aktivitas | Prasyarat eksekusi |
|---|---|---|---|
| `nmap` | Inventaris port + service (`-sV --version-light -T3 -oX -`) | `network_inventory` (aktif) | `--run-tools --approve-tools`, `allow_active_testing: true`, scope CIDR/domain |
| `nuclei` | Pemeriksaan template web (`-u <target> -jsonl ...`) | `web_assessment` (aktif) | sama seperti nmap |
| `zap` | Baseline pasif via `zap-baseline.py -t <target> -J -` | `web_assessment` (aktif) | sama seperti nmap; skrip ZAP harus tersedia sebagai binary `zap-baseline.py` |
| `semgrep` | Analisis statis (`--json --config auto --quiet`) | `source_code_review` (pasif) | `--run-tools --approve-tools`, scope path |
| `trivy` | `trivy fs --format json --quiet` | `infrastructure_review` (pasif) | `--run-tools --approve-tools`, scope path |
| `gitleaks` | Deteksi rahasia teredaksi | `source_code_review` (pasif) | `--run-tools --approve-tools`, scope path |

Tool yang diminta tetapi tidak terpasang → record `unavailable`; yang ditolak
policy → record `denied` tanpa perintah aktual. Keduanya tercatat di job dan
audit. Daftar argv lengkap ada di [ARCHITECTURE.md](ARCHITECTURE.md).

## 12. Status Integrasi Platform AI

| Platform | Mode | Terpasang di mesin ini | Verifikasi |
|---|---|---|---|
| Echelon CLI | Native CLI | binary hasil build | **Terverifikasi**: test suite + eksekusi CLI |
| OpenCode `v2.0.26` | Native agent/command/skill | `.opencode/` proyek + `~/.agents/skills/echelon-*` | **Discovery terverifikasi**: `opencode debug agents` memuat agent `echelon` (primary) + 3 subagent `echelon-*` dengan permission terurai; 5 skill `echelon-*` terdaftar. Sesi model penuh (`/start` → CLI → laporan) dan eksekusi command **belum diverifikasi** (`NOT VERIFIED`). |
| OpenBot `0.95.0` | Adapter package | 5 home skill di `~/.agents/skills/echelon-*`; instruksi agent tersedia di `integrations/openbot/agent/AGENTS.md` | **File & aturan parser terverifikasi** (nama = folder, deskripsi ≤1024, ukuran ≤256 KB). Pemuatan di sesi OpenBot dan pembuatan agent khusus **belum terverifikasi** (`NOT VERIFIED`; antarmuka otomasi OpenBot belum aktif). |
| Claude Code / Claude Agent Skills | Skill export / manual | tidak | `NOT VERIFIED` |
| ChatGPT | Manual setup | tidak | `NOT VERIFIED`; host tidak mengeksekusi binary lokal |
| Antigravity | Skill export / manual | tidak | `NOT VERIFIED` |
| Generic Markdown agent | Skill export | tidak | `NOT VERIFIED` |

Perintah `echelon platforms` menampilkan klasifikasi yang sama; flag
`runtime_verified` hanya `true` untuk `echelon-cli`. Detail, batasan, dan
langkah instalasi: [`integrations/README.md`](integrations/README.md),
[`integrations/opencode/README.md`](integrations/opencode/README.md),
[`integrations/openbot/README.md`](integrations/openbot/README.md), dan
[COMPATIBILITY.md](COMPATIBILITY.md).

## 13. Contoh Alur Kerja

### a. Review statis header web (tanpa request live)

```powershell
echelon --root . assess https://lab.example.invalid --auth LAB-001 `
    --kind web --headers-file captures\lab-headers.txt --report-kind technical
echelon --root . validate JOB-...
echelon --root . audit verify
```

### b. Review statis OpenAPI

```powershell
echelon --root . assess "Lab API" --auth LAB-001 --kind api `
    --spec-file specs\openapi.json --report-kind technical
```

### c. Review source code lokal (rahasia diredaksi)

```powershell
echelon --root . assess .\samples\project --auth LAB-001 `
    --kind source_code --report-kind research
```

### d. Tool eksternal (hanya dengan persetujuan eksplisit)

```powershell
echelon --root . tools list
echelon --root . assess .\samples\project --auth LAB-001 --kind source_code `
    --run-tools --approve-tools --report-kind enterprise
```

### e. Draft responsible disclosure

```powershell
echelon --root . disclosure JOB-...
# Draft ditulis ke archive/drafts/... dan selalu bertanda "DRAFT — NOT SENT".
```

### f. Memakai Echelon dari agent AI

- OpenCode: pilih agent **Echelon**, lalu jalankan `/start` atau
  `/echelon-report <job-id> technical`.
- OpenBot: pada agent yang memakai instruksi Echelon, ketik `start`.
- Agent akan meminta jenis asesmen, target, dan detail otorisasi; tidak
  menjalankan asesmen sebelum konteks otorisasi `active` diimpor.

## 14. Kemampuan Pelaporan

Laporan dirender dari data arsip (tidak menjalankan ulang tool) dan memuat
metadata job, ringkasan, scope, metodologi/tugas, record eksekusi, detail
temuan, limitasi, register bukti, dan catatan audit.

| `--report-kind` | Sasaran | Ciri |
|---|---|---|
| `simple` | Non-teknis | Ringkasan singkat. |
| `technical` | Tim teknis | Detail tugas, eksekusi, temuan, bukti, limitasi. |
| `bounty` | Program bug bounty | Format laporan + bagian draft disclosure. |
| `enterprise` | Manajemen/enterprise | Penekanan risiko, cakupan, dan kepatuhan alur. |
| `research` | Riset | Rantai bukti dan catatan validitas. |

Setiap temuan membawa status validator (`Confirmed`, `Likely`, `Needs Review`,
`False Positive`, `Informational`), severity, confidence, evidence ID, dan
riwayat verifikasi. Format selain Markdown (PDF/DOCX/HTML) belum tersedia.
Draft disclosure selalu `DRAFT — NOT SENT` dan tidak pernah dikirim otomatis.

## 15. Kebijakan Keamanan

- **Defensif saja** — tidak ada eksploitasi otonom, pencurian kredensial,
  persistence, evasion, pengujian destruktif, DoS, eksfiltrasi, atau lateral
  movement.
- **Zero-trust terhadap input** — output scanner diperlakukan sebagai input
  tidak tepercaya; temuan non-`Confirmed` tidak pernah otomatis `Critical`.
- **Fail closed** — rantai audit rusak → operasi gagal (exit 3).
- **Audit tamper-evident** — setiap aksi penting dicatat di `audit.jsonl`
  dengan SHA-256 hash chain.
- **Redaksi** — nilai rahasia dari gitleaks dan source scanner diredaksi
  sebelum masuk arsip.
- **Tidak ada pengiriman eksternal** — tidak ada email/pesan/upload otomatis.
- **Integrasi AI tidak melemahkan core** — agent tidak dapat melewati
  otorisasi/policy; instruksi agent bukan otorisasi.

Detail model ancaman, pelaporan kerentanan, dan praktik aman:
[SECURITY.md](SECURITY.md).

## 16. Limitasi

Belum diimplementasikan atau di luar cakupan v0.1.0:

- Live research sync ke NVD/OWASP/etc. (katalog hanya lokal, `offline_only`).
- Request HTTP langsung dari CLI atau pengujian aktif di luar eksekusi tool
  yang diotorisasi dan disetujui.
- Instalasi tool otomatis, eksekusi tool tanpa persetujuan manusia, atau
  command builder bebas.
- Format laporan selain Markdown; eksekusi paralel (`max_concurrency` belum
  dipakai); penegakan retensi otomatis (`data_retention.days`).
- Verifikasi end-to-end host AI: OpenCode (sesi model penuh + eksekusi
  command), OpenBot (pemuatan skill di sesi nyata), Claude Code, ChatGPT,
  Antigravity, generic.
- Eksekusi tool nyata di lingkungan pengujian: hanya parser fixture dan jalur
  penolakan yang diuji; versi/flag tool dapat berubah dan memerlukan
  penyesuaian parser.
- Pengiriman disclosure otomatis (tidak akan pernah ada).
- Tidak ada jaminan bahwa Echelon menemukan semua kerentanan atau menggantikan
  scanner profesional.

## 17. Panduan Kontribusi

Kontribusi terbuka untuk perbaikan bug, parser, dokumentasi, tes, dan adapter
platform. Aturan utama:

- Jangan menambah klaim yang tidak diverifikasi atau capability yang belum
  diimplementasikan.
- Pertahankan gerbang otorisasi/policy dan tambahkan tes untuk setiap
  perubahan perilaku.
- Jalankan `cargo fmt --check`, `cargo test`, dan `cargo clippy --all-targets`.
- Jangan memasukkan rahasia nyata, data asesmen pribadi, atau path absolut
  mesin pengembang.

Detail: [CONTRIBUTING.md](CONTRIBUTING.md).

## 18. Lisensi

MIT — lihat [LICENSE](LICENSE).

## 19. Roadmap

Rencana arah pengembangan (belum tentu masuk versi berikutnya dan tanpa
tanggal komitmen):

- Verifikasi runtime end-to-end untuk adapter OpenBot dan OpenCode.
- CI untuk `fmt`, `clippy`, `test` lintas Windows/Linux/macOS.
- Format laporan tambahan (HTML/PDF) dan ekspor mesin.
- Sinkronisasi katalog riset dengan sumber daring tervalidasi (tetap dengan
  provenance).
- Eksekusi tugas paralel terkontrol dan penegakan retensi data.
- Parser tool yang tahan terhadap perubahan format keluaran versi baru.
- Adapter platform tambahan hanya setelah perilakunya terverifikasi.

---

**Dokumentasi lain:** [ARCHITECTURE.md](ARCHITECTURE.md) ·
[COMPATIBILITY.md](COMPATIBILITY.md) · [SECURITY.md](SECURITY.md) ·
[CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) ·
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) · [integrations/](integrations/README.md) ·
[skills/](skills/)
