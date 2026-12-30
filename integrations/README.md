# Universal AI Skill Package — ECHELON SECURITY v0.1.0

Paket distribusi agar ECHELON SECURITY dapat dipakai dari beberapa lingkungan
AI tanpa menduplikasi atau melemahkan kebijakan keamanan. Semua adapter
memakai satu sumber kebijakan: [`core/ECHELON-CORE.md`](core/ECHELON-CORE.md).
Penegakan otorisasi/policy tetap di binary Rust `echelon`, bukan di host AI.

## Struktur

```text
integrations/
  README.md                  # dokumen ini
  manifest.yaml              # metadata skill, frontmatter, dan platform
  core/ECHELON-CORE.md       # identitas + kebijakan + kontrak CLI (sumber kebenaran)
  skills/                    # 5 skill universal (SKILL.md per folder)
    echelon-security/            # entry point: start, aturan, alur, error handling
    echelon-web-api-review/      # review statis header HTTP & OpenAPI
    echelon-source-review/       # review source/secret lokal + tool opsional
    echelon-network-inventory/   # inventaris nmap dengan persetujuan
    echelon-evidence-reporting/  # validasi bukti, laporan, draft disclosure
  openbot/                   # adapter OpenBot: agent/AGENTS.md + install.ps1
  opencode/                  # adapter OpenCode: agents/, commands/, install.ps1
  claude-code/README.md      # panduan manual (skill export)
  claude-agent-skills/README.md
  chatgpt/README.md          # panduan manual
  antigravity/README.md      # panduan manual (skill export)
  generic/README.md          # host lain yang mendukung folder SKILL.md
```

## Platform & mode integrasi

| Platform | Mode | File terpasang | Status verifikasi |
|---|---|---|---|
| Echelon CLI (terminal lokal) | Native CLI | binary `echelon` | **Runtime terverifikasi** (test suite + eksekusi CLI) |
| OpenCode V2 | Native agent/command/skill | `.opencode/` (proyek) + `~/.agents/skills/echelon-*` | Discovery agent/skill terverifikasi (`opencode v2.0.26`); satu sesi model penuh **NOT VERIFIED** |
| OpenBot 0.95.0 | Adapter package (home skills + `AGENTS.md`) | `~/.agents/skills/echelon-*`, instruksi agent disiapkan | File + aturan parsing terverifikasi; pemuatan di sesi OpenBot **NOT VERIFIED** |
| Claude Code / Claude Agent Skills | Skill export / manual | tidak dipasang | **NOT VERIFIED** |
| ChatGPT | Manual setup | tidak dipasang | **NOT VERIFIED** (tidak mengeksekusi binary lokal) |
| Antigravity | Skill export / manual | tidak dipasang | **NOT VERIFIED** |
| Generic Markdown agent | Skill export | tidak dipasang | **NOT VERIFIED** |

Definisi mode:

- **Native CLI** — binary pertama-party; tidak melibatkan host AI.
- **Native agent** — memakai konvensi konfigurasi native host (agent,
  command, skill) dan diverifikasi dapat ditemukan oleh host tersebut.
- **Adapter package** — paket yang dipasang ke lokasi discovery yang
  didokumentasikan host (mis. home skills OpenBot) + file instruksi agent.
- **Skill export / manual** — salinan `SKILL.md`/Markdown untuk ditempatkan
  manual; tidak ada klaim runtime.
- **Manual setup** — host percakapan tanpa eksekusi lokal; hanya panduan.

`echelon platforms` menampilkan klasifikasi dan catatan yang sama; flag
`runtime_verified` hanya `true` untuk `echelon-cli`.

## Instalasi

Prasyarat: binary `echelon` sudah dibangun (`cargo build --release`) atau ada
di `PATH`. Semua perintah dijalankan dari root repositori.

```powershell
# OpenBot: 5 skill ke %USERPROFILE%\.agents\skills (lokasi home-skill OpenBot)
powershell -ExecutionPolicy Bypass -File integrations\openbot\install.ps1

# OpenCode: agents, commands, skills ke .opencode\ (tingkat proyek)
powershell -ExecutionPolicy Bypass -File integrations\opencode\install.ps1

# Host lain: ekspor Markdown/YAML lalu tempatkan manual
echelon skills export --platform claude-code --out .\export-claude
```

Installer OpenCode tidak menyentuh `~/.config/opencode`. Installer OpenBot
tidak menimpa skill lain dan hanya mengganti folder `echelon-*` bila `-Force`
diberikan; instruksi agent hanya ditulis ke `-AgentDir` yang dipilih dengan
backup `AGENTS.md.bak-<timestamp>`.

## Konfigurasi & contoh

- Konfigurasi workspace: `config/echelon.yaml` (default restriktif;
  `allow_active_testing: false`, `require_human_approval: true`,
  `allow_auto_install: false`).
- Template otorisasi: `config/auth-example.yaml` (`status: pending`, wajib
  diisi & diaktifkan manusia; lihat field `scope.domains`, `scope.cidrs`,
  `scope.paths`, `scope.activities`, `valid_from`, `valid_until`).
- Mulai cepat di agent: ketik `start` (OpenBot/agent) atau `/start` (OpenCode).

## Batasan kompatibilitas

- Skill adalah instruksi, bukan batas keamanan. Semua penegakan ada di
  `echelon` (otorisasi, policy, persetujuan tool, audit hash-chain).
- Eksekusi CLI dari dalam host AI bergantung pada izin terminal/shell host.
  Bila host tidak mengizinkan eksekusi, agent hanya memberikan perintah lokal
  dan tidak mensimulasikan hasil.
- Format `SKILL.md`, frontmatter, dan mekanisme discovery dapat berubah antar
  versi host; verifikasi ulang setelah memperbarui host.
- `claude-code`, `chatgpt`, `antigravity`, dan `generic` hanya panduan/ekspor;
  tidak ada klaim kompatibilitas runtime.

## Memperbarui paket

Ubah sumber di `integrations/` (bukan salinan terpasang), lalu jalankan ulang
kedua installer. Untuk mengganti file `.opencode` yang sudah ada, gunakan
`-Force` pada installer OpenCode.
