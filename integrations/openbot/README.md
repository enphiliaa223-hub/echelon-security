# Adapter OpenBot

Integrasi untuk OpenBot desktop (diuji terhadap OpenBot 0.95.0 di Windows).

## Cara OpenBot menemukan skill dan instruksi (fakta dari aplikasi)

Hasil inspeksi `OpenBot.exe` / `resources/app.asar` (OpenBot 0.95.0):

- **Home skills** dibaca dari `%USERPROFILE%\.agents\skills\<slug>\SKILL.md`
  (kode: `HOME_SKILL_FOLDER = ".agents/skills"`, `listHomeSkills`).
- Validasi frontmatter: `name` **wajib sama dengan nama folder** (`slug`),
  `description` wajib ada dan maksimal 1024 karakter, ukuran `SKILL.md`
  maksimal 256 KB, total maksimal 200 skill. Folder yang mengandung
  `.openbot-` atau punya penanda `.openbot-managed.json` diperlakukan sebagai
  skill milik OpenBot, bukan skill pengguna. Echelon **tidak** membuat penanda
  itu.
- **Instruksi agent** ada di `%USERPROFILE%\OpenBot\Agents\agent-<uuid>\AGENTS.md`
  (satu file per agent; agent bawaan: OpenBot, Penny, Nova, Cargo).
- **CLI OpenBot** ada di
  `%LOCALAPPDATA%\Programs\OpenBot\resources\cli\openbot-cli.mjs` (butuh
  `%APPDATA%\OpenBot\automation\{url,token}`; hanya aktif bila "Local scripts"
  diizinkan pada agent). Tidak ada `openbot` di `PATH`.
- OpenBot tidak membaca `.opencode/agents`, `.claude/skills`, atau format
  OpenCode; karena itu adapter ini hanya memakai konvensi OpenBot di atas.

## Isi paket

| Berkas | Fungsi |
|---|---|
| `agent/AGENTS.md` | Identitas dan instruksi agent Echelon untuk satu agent OpenBot. |
| `install.ps1` | Menyalin 5 skill `echelon-*` ke `~\.agents\skills` dan (opsional) memasang `AGENTS.md` ke folder agent tertentu dengan backup. |
| `../skills/*/SKILL.md` | Skill universal: `echelon-security`, `echelon-web-api-review`, `echelon-source-review`, `echelon-network-inventory`, `echelon-evidence-reporting`. |

## Instalasi

```powershell
# 1) Skill saja (lokasi discovery home-skill OpenBot)
powershell -ExecutionPolicy Bypass -File integrations\openbot\install.ps1

# 2) Skill + instruksi agent (disarankan: pakai agent khusus, bukan agent utama)
powershell -ExecutionPolicy Bypass -File integrations\openbot\install.ps1 -AgentDir "$HOME\OpenBot\Agents\agent-<uuid>"
```

Untuk agent khusus: buat agent baru di aplikasi OpenBot (atau pakai agent yang
memang untuk keperluan keamanan), lalu jalankan perintah kedua. Script membuat
backup `AGENTS.md.bak-<timestamp>` sebelum menimpa.

Alternatif tanpa script (setelah "Local scripts" diizinkan pada agent):

```powershell
node "$env:LOCALAPPDATA\Programs\OpenBot\resources\cli\openbot-cli.mjs" agent instructions <agent> --set integrations\openbot\agent\AGENTS.md
```

## Cara memakai

Ketik `start` di chat agent yang memakai instruksi Echelon. Agent akan
memperkenalkan diri, menjelaskan kemampuan dan limitasi, lalu meminta jenis
asesmen, target, dan detail otorisasi. Skill `echelon-*` akan dimuat sesuai
kebutuhan. Untuk menjalankan CLI, agent memerlukan akses terminal dari OpenBot
sesuai izin platform; jika tidak tersedia, agent hanya memberikan perintah
yang bisa dijalankan pengguna secara lokal dan tidak akan mensimulasikan hasil.

## Status verifikasi

- File skill terpasang di `~\.agents\skills\echelon-*` dan lolos aturan
  validasi frontmatter OpenBot 0.95.0 (lihat laporan rilis).
- Discovery dan pemuatan instruksi di dalam sesi OpenBot **belum terverifikasi
  runtime** pada lingkungan ini: antarmuka otomasi OpenBot (`openbot-cli`)
  mengembalikan exit 5 karena belum ada agent dengan "Local scripts" aktif,
  dan tidak ada API lokal tanpa token. Verifikasi manual: buka chat agent,
  ketik `start`.
- Eksekusi `echelon` dari terminal agent bergantung pada izin terminal OpenBot
  dan ketersediaan binary di `PATH` atau path absolut.

## Batasan

- Tidak ada penulisan langsung ke database OpenBot atau pembuatan agent
  otomatis; pembuatan agent tetap melalui aplikasi.
- Instruksi agent bukan lapisan keamanan; penegakan otorisasi/policy tetap di
  binary `echelon`.
