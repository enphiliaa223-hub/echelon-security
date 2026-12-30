# Adapter OpenCode

Integrasi native OpenCode V2 (diuji terhadap `opencode v2.0.26` di Windows).
Semua komponen dipasang di tingkat **proyek** (`.opencode/`), bukan di
konfigurasi global `~/.config/opencode`, sehingga konfigurasi global pengguna
tidak diubah.

## Konvensi native yang dipakai (sesuai dokumentasi OpenCode V2)

- **Agent**: `.opencode/agents/<id>.md` — frontmatter `description`, `mode`,
  `permissions` (daftar `action`/`resource`/`effect`), body menjadi system
  prompt. ID diambil dari nama file.
- **Command**: `.opencode/commands/<nama>.md` — frontmatter `description`,
  `agent`; body adalah template prompt (`$ARGUMENTS`).
- **Skill**: `.opencode/skills/<id>/SKILL.md` — frontmatter `name`,
  `description`; ID diambil dari nama direktori. OpenCode juga membaca
  `~/.agents/skills` (kompatibilitas global) dengan ID yang sama.
- **Permission**: aturan berurutan, aturan terakhir yang cocok menang.
  `action` yang dipakai: `*`, `read`, `glob`, `grep`, `skill`, `subagent`,
  `shell`. `*` + `deny` di baris pertama, lalu pengecualian spesifik.

## Isi adapter

| Berkas | Peran |
|---|---|
| `agents/echelon.md` | Agent utama (`mode: primary`) — identitas Echelon, aturan keamanan, orkestrasi. |
| `agents/echelon-web-api.md` | Subagent spesialis review statis web/API. |
| `agents/echelon-source.md` | Subagent spesialis source/dependency lokal. |
| `agents/echelon-evidence.md` | Subagent validasi bukti, laporan, draft disclosure. |
| `commands/start.md` | `/start` — perkenalan Echelon, kemampuan, limitasi, dan permintaan detail otorisasi. |
| `commands/echelon-report.md` | `/echelon-report <job-id> [kind]` — verifikasi ulang dan render laporan. |
| `../skills/echelon-*/SKILL.md` | Lima skill universal (disalin ke `.opencode/skills/`). |

### Batas izin agent utama

- `deny` untuk semua aksi; lalu `allow` hanya untuk `read`/`glob`/`grep`,
  `skill` dengan resource `echelon-*`, `subagent` untuk tiga subagent Echelon,
  dan `shell` hanya untuk perintah yang diawali `echelon ` atau `echelon.exe `.
- `cargo run -- *` memakai `effect: ask` (butuh persetujuan pengguna).
- Edit, write, patch, webfetch, websearch, dan shell lain **ditolak** bagi
  agent Echelon. Penulisan laporan/arsip dilakukan oleh binary `echelon`.
- Subagent mewarisi batas yang sama tanpa kemampuan memanggil subagent lain.

Catatan: permission OpenCode adalah preferensi pengguna, bukan batas keamanan
mutlak. Penegakan otorisasi/policy tetap di binary `echelon`.

## Instalasi

```powershell
powershell -ExecutionPolicy Bypass -File integrations\opencode\install.ps1
```

Script menyalin `agents/`, `commands/`, dan `skills/` ke `.opencode/` pada root
proyek (default: root repositori ini). Tidak menyentuh `~/.config/opencode`.

## Cara memakai

1. Bangun binary: `cargo build --release` (menghasilkan
   `target\release\echelon.exe`), atau pastikan `echelon` ada di `PATH`.
2. Di OpenCode, pilih agent **Echelon** (agent utama) pada sesi di workspace ini.
3. Jalankan `/start`, atau ketik `start`. Agent memperkenalkan diri, menjelaskan
   kemampuan/limitasi, lalu meminta jenis asesmen, target, dan detail otorisasi.
4. Ikuti alur di skill `echelon-security`: `init` → `scope template` → isi &
   aktifkan oleh pengguna → `scope validate` → `scope import` → `assess` →
   `validate`/`audit verify` → laporan.

Contoh:

```text
/start
/start Saya ingin review header untuk https://lab.example.invalid
/echelon-report JOB-20261230-000000-abc123 technical
```

## Verifikasi

```powershell
opencode debug agents        # cari id "echelon", "echelon-web-api", ...
opencode api get /api/skill  # cari id "echelon-security", ...
opencode api get /api/command
```

Hasil aktual verifikasi pada mesin ini dicatat di laporan rilis dan
`RELEASE_CHECKLIST.md`. Yang diverifikasi: penemuan agent/skill/command oleh
runtime OpenCode dan parsing permission. Yang **tidak** diverifikasi: eksekusi
satu sesi model penuh (memanggil LLM/API) dan pembuatan file laporan nyata
melalui sesi tersebut.

## Error handling

Exit code CLI: `0` sukses · `1` error input/validasi/IO · `2` ditolak
otorisasi/policy · `3` rantai audit tidak valid (fail closed, agent berhenti).
Jika binary tidak ditemukan atau shell ditolak permission, agent melaporkan
hal itu dan memberikan perintah lokal yang bisa dijalankan pengguna; tidak
mensimulasikan hasil.
