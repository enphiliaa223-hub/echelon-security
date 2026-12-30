# Changelog

Format mengikuti Keep a Changelog; versi mengikuti Semantic Versioning.

## [0.1.0] — 2026-12-30

Rilis awal. Semua yang tercantum di bawah adalah implementasi nyata yang teruji otomatis; belum ada rilis sebelumnya.

### Ditambahkan

- **CLI `echelon`** (clap): `init`, `config show|validate`, `scope import|list|show|validate|template`, `tools list`, `research`, `assess`, `resume`, `status`, `report`, `disclosure`, `validate`, `audit verify|show`, `platforms`, `skills export`, `selfcheck`. Global `--root`.
- **Core**:
  - `config`: konfigurasi YAML berdefault restriktif; validasi menolak `require_human_approval=false` dan `allow_auto_install=true`.
  - `authorization`: aktivitas defensif, blocklist operasi terlarang, scope domain/wildcard/CIDR/path dengan exclusions, rentang waktu, status, `AuthStore`.
  - `policy`: `check_prepare`, `check_assessment`, `check_operation`, `check_research`.
  - `audit`: log JSONL append-only dengan SHA-256 hash chain; verifikasi saat buka dan `audit verify`.
  - `validation`: model bukti berhash SHA-256, `Finding::from_raw`, aturan validator (scanner-only tidak pernah Confirmed; heuristic `PatternMatch` maksimal Likely; konflik → NeedsReview; refuting → FalsePositive).
  - `risk`: skoring hybrid dengan severity terpisah dari confidence; non-Confirmed maksimal High; FP/Informational nol.
  - `execution`: `ExecutionEngine::run_tool` tergerbang policy, argv langsung tanpa shell, timeout, record untuk Denied/Unavailable/Failed/Success.
  - `workflow`: model `Job` bertahap (Plan → Collect → Validate → Risk → Report → Done) dengan persistensi.
- **Integrasi tool**: adapter `nmap`, `nuclei`, `zap`, `semgrep`, `trivy`, `gitleaks` dengan deteksi `which` + versi, perintah tetap, parser berbasis fixture, validasi argumen target. Redaksi rahasia gitleaks.
- **Specialist**: `web` (tangkapan header HTTP + cookie), `api` (OpenAPI statis), `source_code` (pemindaian read-only + redaksi + `unsafe` informasional), `evidence` (digest bundle deterministik), `research` (katalog offline).
- **Intelligence**: katalog offline OWASP/CWE/CVE/MITRE dengan pencarian, validasi entri, impor tervalidasi (add/update/duplikat/tolak), penyimpanan lokal.
- **Reporting**: lima jenis laporan Markdown (`simple`, `technical`, `bounty`, `enterprise`, `research`) + draft responsible disclosure berdiri sendiri (DRAFT, tidak dikirim).
- **Archive**: persistensi job/laporan/draft atomik dengan guard path.
- **Adapters**: profil platform dengan status verifikasi jujur (hanya `echelon-cli` yang `runtime_verified=true`; `opencode` = `native_agent`, `openbot` = `adapter_package`, lainnya `skill_export`/`manual_setup`) dan ekspor skill pack.
- **Skills**: 11 skill Markdown + `manifest.yaml`.
- **Paket integrasi AI (`integrations/`)**: kebijakan kanonik `core/ECHELON-CORE.md`; 5 skill universal (`echelon-security`, `echelon-web-api-review`, `echelon-source-review`, `echelon-network-inventory`, `echelon-evidence-reporting`) untuk folder `SKILL.md`; adapter native OpenCode (agent utama + 3 subagent, command `/start` dan `/echelon-report`, installer `.opencode/`); adapter OpenBot (instruksi agent `AGENTS.md`, installer home skills ke `%USERPROFILE%\.agents\skills`); panduan manual Claude Code/Claude Agent Skills/ChatGPT/Antigravity/generic; `integrations/manifest.yaml`; `RELEASE_CHECKLIST.md`.
- **Verifikasi integrasi (Windows)**: discovery OpenCode v2.0.26 atas agent `echelon` + 3 subagent dan 5 skill `echelon-*`; validasi 5 home skill terhadap aturan parser OpenBot 0.95.0. Pemuatan di sesi OpenBot dan sesi model penuh OpenCode belum diverifikasi (dicatat `NOT VERIFIED`).
- **Konfigurasi contoh**: `config/echelon.yaml`, `config/auth-example.yaml`.
- **Dokumentasi**: README, ARCHITECTURE, COMPATIBILITY, SECURITY, CONTRIBUTING, CHANGELOG, LICENSE (MIT).
- **Tes**: 83 unit test, 9 tes integrasi end-to-end, 1 tes CLI; fixture untuk keenam format tool, header HTTP, OpenAPI, dan contoh source tree. Total 93 tes lulus pada mesin pengembangan; tes tidak menjalankan scan jaringan nyata.

### Tidak disertakan (sengaja / belum)

- Live sync katalog ke sumber internet.
- Request HTTP langsung dari CLI; `web` specialist hanya memproses tangkapan header milik pengguna.
- Instalasi tool otomatis, eksekusi tool tanpa approval, atau perintah bebas.
- Format laporan selain Markdown; eksekusi paralel; penegakan retensi otomatis.
- Verifikasi end-to-end host AI: sesi model penuh OpenCode, pemuatan skill di sesi OpenBot, serta adapter runtime Claude Code, ChatGPT, Antigravity, atau host generik (hanya panduan/ekspor).
- Pengiriman disclosure otomatis.
