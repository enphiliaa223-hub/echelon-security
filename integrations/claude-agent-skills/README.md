# Claude Agent Skills (portable `SKILL.md` layout)

Status: **NOT VERIFIED** di lingkungan ini (tidak ada runtime Agent Skills
yang dijalankan).

Folder `integrations/skills/echelon-*` mengikuti tata letak portabel Agent
Skills: satu folder per skill berisi `SKILL.md` dengan frontmatter `name` dan
`description` (nama folder = `name`, deskripsi <= 1024 karakter, file <=
256 KB). Salin folder yang diinginkan ke direktori skill yang didukung host
Agent Skills Anda, lalu pastikan binary `echelon` tersedia di terminal host.

Untuk identitas dan kebijakan lengkap, sertakan
`integrations/core/ECHELON-CORE.md` sebagai instruksi sistem/agent.

Penegakan keamanan tetap di binary `echelon`; skill tidak pernah menjadi bukti
otorisasi.
