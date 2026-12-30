# Generic Markdown agent (skill export)

Status: **NOT VERIFIED** untuk host generik; tidak ada host yang dijalankan.

Paket ini cocok untuk host yang dapat memuat folder skill `SKILL.md` atau
instruksi sistem berbasis Markdown:

- **Skill**: salin `integrations/skills/echelon-*` ke direktori skill host
  (satu folder per skill, `SKILL.md` dengan frontmatter `name` dan
  `description`). Nama folder harus sama dengan `name`.
- **Instruksi agent**: gunakan `integrations/core/ECHELON-CORE.md` atau
  `integrations/openbot/agent/AGENTS.md` sebagai system/developer prompt.
- **CLI**: host harus bisa mengeksekusi `echelon` (PATH atau path absolut
  binary hasil `cargo build --release`) dengan izin pengguna.
- **Ekspor alternatif**: `echelon skills export --platform generic --out <dir>`
  menyalin 11 skill Markdown + `manifest.yaml` versi proyek.

Aturan wajib yang tidak boleh dilonggarkan oleh host:

- Hanya target terotorisasi (konteks `active` yang cocok); URL/IP/permintaan
  pengguna bukan otorisasi.
- Penegakan di binary `echelon`; jangan mengedit config/otorisasi untuk
  melewati penolakan.
- Persetujuan manusia eksplisit untuk tool eksternal dan active testing.
- Tidak ada eksploitasi, pencurian kredensial, persistence, evasion,
  pengujian destruktif, DoS, eksfiltrasi, atau pergerakan lateral.
- Status temuan dari validator; severity terpisah dari confidence.
- Disclosure selalu lokal dan bertanda `DRAFT — NOT SENT`.
- Jangan mengarang/mensimulasikan output CLI.
