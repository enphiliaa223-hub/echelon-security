# Kompatibilitas Platform & Tool

Dokumen ini menyatakan apa yang **benar-benar diverifikasi** dan apa yang belum.
Tidak ada klaim kompatibilitas runtime untuk host yang belum dijalankan.
Sumber kebijakan bersama untuk semua adapter:
[`integrations/core/ECHELON-CORE.md`](integrations/core/ECHELON-CORE.md).

## 1. Matriks Platform

| Platform | Mode integrasi | Terpasang di mesin pengembangan | Status verifikasi |
|---|---|---|---|
| Echelon CLI (terminal lokal) | Native CLI | binary `target\release\echelon.exe` | **Runtime terverifikasi**: test suite + eksekusi CLI di Windows (Rust 1.100.1). |
| OpenCode `v2.0.26` | Native agent | `.opencode/agents`, `.opencode/commands`, `.opencode/skills`; skill global di `~/.agents/skills/echelon-*` | **Discovery/loading terverifikasi**: `opencode debug agents` memuat `echelon` (primary) + `echelon-web-api`, `echelon-source`, `echelon-evidence` (subagent) dengan permission terurai; `/api/skill` dan sesi ini menampilkan 5 skill `echelon-*`. **End-to-end NOT VERIFIED**: satu sesi model penuh (`/start` → CLI → laporan) dan eksekusi command tidak dijalankan; `/api/command` server menunjuk direktori home pengguna (lokasi default server), bukan proyek. |
| OpenBot `0.95.0` | Adapter package (home skills + `AGENTS.md`) | 5 folder `~/.agents/skills/echelon-*`; instruksi agent disediakan di `integrations/openbot/agent/AGENTS.md` (belum ditulis ke agent tertentu) | **File & aturan parser terverifikasi**: lolos aturan `HomeSkills.list` (nama = folder, deskripsi ≤1024, file ≤256 KB, tanpa `.openbot-managed.json`). **Runtime NOT VERIFIED**: pemuatan di sesi OpenBot tidak teramati; `openbot-cli` mengembalikan exit 5 karena belum ada agent dengan "Local scripts" aktif; tidak ada API lokal tanpa token. |
| Claude Code | Skill export / manual setup | tidak | **NOT VERIFIED**; runtime Claude Code tidak dijalankan. |
| Claude Agent Skills | Skill export (layout `SKILL.md` portabel) | tidak | **NOT VERIFIED**; runtime tidak dijalankan. |
| ChatGPT | Manual setup | tidak | **NOT VERIFIED**; host percakapan tidak mengeksekusi binary lokal. |
| Antigravity | Skill export / manual setup | tidak | **NOT VERIFIED**; runtime tidak dijalankan. |
| Generic Markdown agent | Skill export | tidak | **NOT VERIFIED**; host generik tidak dijalankan. |

`echelon platforms` menampilkan klasifikasi yang sama. Flag
`runtime_verified` hanya `true` untuk `echelon-cli`, karena hanya integrasi itu
yang dijalankan end-to-end; unit test `only_cli_is_marked_runtime_verified`
menegakkan hal ini. Discovery OpenCode dan validasi file OpenBot dicatat di
kolom terpisah di atas dan di `integrations/manifest.yaml`
(`discovery_verified`).

### Arti mode integrasi

- **Native CLI** — binary pertama-party; tidak memerlukan host AI.
- **Native agent** — konfigurasi native host (agent/command/skill) yang
  ditemukan oleh host tersebut; untuk OpenCode V2 di `.opencode/`.
- **Adapter package** — paket yang dipasang ke lokasi discovery yang
  didokumentasikan host (home skills OpenBot di `~/.agents/skills`) ditambah
  file instruksi agent (`AGENTS.md`).
- **Skill export / manual setup** — `echelon skills export --platform <id>
  --out <dir>` menyalin `skills/*.md`, `skills/manifest.yaml`, dan menulis
  `ECHELON-EXPORT.md` berisi mode serta status verifikasi. Ini **bukan**
  instalasi dan tidak mengubah konfigurasi host. Skill universal juga tersedia
  sebagai folder `integrations/skills/echelon-*/SKILL.md`.

### Detail OpenBot (fakta dari aplikasi 0.95.0)

- Lokasi instalasi: `%LOCALAPPDATA%\Programs\OpenBot\OpenBot.exe`; resource di
  `resources\app.asar`; CLI di `resources\cli\openbot-cli.mjs`; data pengguna
  di `%APPDATA%\OpenBot`; workspace agent di `%USERPROFILE%\OpenBot\Agents\agent-<uuid>\AGENTS.md`.
- Discovery home skill: `HOME_SKILL_FOLDER = ".agents/skills"` relatif terhadap
  home pengguna; `listHomeSkills` memvalidasi `name == slug`, `description`
  tidak kosong dan ≤1024 karakter, ukuran `SKILL.md` ≤262144 byte, maksimal
  200 folder. Folder dengan `.openbot-managed.json` atau nama mengandung
  `.openbot-` dianggap skill terkelola OpenBot (bukan skill pengguna).
- OpenBot **tidak** membaca `.opencode/agents`, `.claude/skills`, atau format
  agent OpenCode. Skill OpenBot memakai `~/.agents/skills/<slug>/SKILL.md`.
- `openbot-cli` membutuhkan `%APPDATA%\OpenBot\automation\{url,token}`, yang
  dibuat hanya bila "Local scripts" diizinkan pada agent. Di lingkungan ini
  folder tersebut tidak ada (exit 5), sehingga verifikasi sesi otomatis tidak
  dapat dilakukan.

### Detail OpenCode V2 (docs resmi + `opencode v2.0.26`)

- Agent: `.opencode/agents/<id>.md` atau `~/.config/opencode/agents/<id>.md`
  (frontmatter `description`, `mode`, `permissions`; body = system prompt).
- Command: `.opencode/commands/<nama>.md` (frontmatter `description`, `agent`;
  body prompt dengan `$ARGUMENTS`).
- Skill: `.opencode/skills/<id>/SKILL.md`, `~/.config/opencode/skills/<id>/SKILL.md`,
  dan kompatibilitas global `~/.claude/skills`, `~/.agents/skills`. ID skill =
  nama direktori; frontmatter `name` hanya label tampilan.
- Permission: daftar aturan `{action, resource, effect}`; aturan terakhir yang
  cocok menang. `effect`: `allow`, `ask`, `deny`.
- Adapter ini hanya menulis ke `.opencode/` proyek; konfigurasi global
  `~/.config/opencode` tidak diubah.

## 2. Tool Eksternal

Semua tool opsional. `echelon tools list` mendeteksi binary di `PATH` dan
memanggil `--version`; tidak ada instalasi otomatis. Pada mesin pengembangan
saat rilis, keenam binary **tidak terdeteksi** (`not installed`), sehingga
eksekusi nyata tidak diverifikasi; yang diuji adalah parser berbasis fixture
dan jalur penolakan/ketidaktersediaan.

| Tool | Peran | Aktivitas | Perintah tetap | Prasyarat eksekusi |
|---|---|---|---|---|
| `nmap` | Inventaris port + service | `network_inventory` (aktif) | `nmap -sV --version-light -T3 -oX - <target>` | `--run-tools --approve-tools`, `allow_active_testing: true`, scope CIDR/domain, human approval |
| `nuclei` | Pemeriksaan template web | `web_assessment` (aktif) | `nuclei -u <target> -jsonl -silent -severity info,low,medium,high,critical` | sama seperti nmap |
| `zap` | Baseline web pasif (`zap-baseline.py`) | `web_assessment` (aktif) | `zap-baseline.py -t <target> -J -` | sama seperti nmap; binary `zap-baseline.py` harus ada di `PATH` |
| `semgrep` | Analisis statis sumber | `source_code_review` (pasif) | `semgrep --json --config auto --quiet <target>` | `--run-tools --approve-tools`, scope path, human approval |
| `trivy` | `trivy fs` lokal | `infrastructure_review` (pasif) | `trivy fs --format json --quiet <target>` | sama seperti semgrep |
| `gitleaks` | Deteksi rahasia teredaksi | `source_code_review` (pasif) | `gitleaks detect --source <target> --report-format json --report-path - --no-banner` | sama seperti semgrep |

Catatan: versi tool tidak dipatok; parser diuji dengan fixture format umum
(nmap XML, nuclei JSONL, ZAP JSON, semgrep JSON, trivy JSON, gitleaks JSON).
Perubahan format oleh versi tool di masa depan dapat memerlukan penyesuaian
parser. Argumen target ditolak bila kosong, diawali `-`, atau mengandung
karakter kontrol; perintah dijalankan langsung tanpa shell.

## 3. Sistem Operasi & Toolchain

| Komponen | Status |
|---|---|
| Windows (PowerShell) | Diuji: build, `cargo test`, `cargo clippy`, eksekusi CLI, verifikasi discovery OpenCode/OpenBot |
| Linux / macOS | Kode Rust portabel, tetapi belum dijalankan pada mesin pengembangan ini |
| Rust edition 2024 | Diuji dengan `rustc 1.100.1` / `cargo 1.100.1` |
| PowerShell 5.1+ | Installer `install.ps1` dijalankan pada Windows |

## 4. Format Data

| Artefak | Format | Catatan |
|---|---|---|
| Konfigurasi | YAML (`config/echelon.yaml`) | `deny_unknown_fields`; field tak dikenal ditolak |
| Otorisasi | YAML (`archive/auth/<id>.yaml`) | `deny_unknown_fields`; template `pending` |
| Job arsip | JSON (`archive/jobs/<id>.json`) | Serialisasi `Job` |
| Laporan | Markdown | Lima jenis; belum ada PDF/HTML/DOCX |
| Log audit | JSONL | SHA-256 hash chain |
| Tangkapan header | Teks HTTP mentah / `curl -D` | Diparsing oleh specialist `web` |
| Spesifikasi API | OpenAPI/Swagger JSON | Review statis |
| Katalog pengetahuan | JSON | Offline; impor tervalidasi |
| Skill universal | `integrations/skills/<id>/SKILL.md` | Frontmatter `name`, `description`; `name` = nama folder |
| Skill proyek | `skills/*.md` + `skills/manifest.yaml` | Metadata YAML + instruksi Markdown untuk ekspor |

## 5. Yang Tidak Diklaim

- Tidak ada klaim bahwa Echelon menggantikan scanner profesional atau
  menjamin keamanan sistem.
- Tidak ada klaim kompatibilitas runtime untuk Claude Code, Claude Agent
  Skills, ChatGPT, Antigravity, atau host generik.
- Tidak ada klaim bahwa sesi model penuh OpenCode atau pemuatan di sesi
  OpenBot sudah diuji.
- Tidak ada klaim live-fetch ke NVD/CVE/CWE/OWASP/MITRE.
- Tidak ada klaim bahwa semua format keluaran versi terbaru tool sudah
  tercakup.
