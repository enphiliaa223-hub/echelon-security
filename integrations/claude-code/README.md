# Claude Code (skill export / manual setup)

Status: **NOT VERIFIED**. Claude Code tidak dijalankan atau diuji di lingkungan
ini; tidak ada file yang dipasang ke `~/.claude`.

## Cara memakai (manual)

1. Ekspor paket Markdown/YAML:
   `echelon skills export --platform claude-code --out .\export-claude`
   atau salin folder `integrations/skills/echelon-*` (format `SKILL.md` dengan
   frontmatter `name` dan `description`).
2. Tinjau isi file sebelum menyalinnya ke direktori skill Claude Code yang
   berlaku pada versi Anda (mis. `~/.claude/skills/<nama>/SKILL.md` untuk
   skill tingkat pengguna, atau lokasi proyek yang didukung).
3. Pastikan binary `echelon` dapat dijalankan dari terminal Claude Code
   (`echelon` di `PATH`, atau path absolut `target\release\echelon.exe`), dan
   setujui eksekusi perintah sesuai mekanisme izin Claude Code.
4. Untuk identitas agent, gunakan `integrations/core/ECHELON-CORE.md` sebagai
   bahan instruksi proyek (`CLAUDE.md`/`AGENTS.md`) bila versi Anda
   mendukungnya.

## Batasan

- Tidak ada installer otomatis untuk Claude Code di paket ini.
- Penegakan otorisasi/policy tetap di binary `echelon`; skill hanya panduan.
- Bila Claude Code tidak dapat mengeksekusi shell, ia hanya boleh memberikan
  perintah untuk dijalankan pengguna; tidak mensimulasikan hasil.
