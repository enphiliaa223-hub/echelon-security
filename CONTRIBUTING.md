# Panduan Kontribusi

Terima kasih telah mempertimbangkan kontribusi ke ECHELON SECURITY. Proyek ini adalah alat keamanan defensif; kontribusi harus mempertahankan invarian keamanan di bawah.

## Invarian yang Tidak Boleh Dilanggar

1. `permissions.require_human_approval` wajib `true` dan `allow_auto_install` wajib `false`; jangan melonggarkan validasi.
2. Tidak ada eksekusi tool di luar `ExecutionEngine::run_tool`; jangan menambah `Command::new` untuk tool selain di engine/adapter.
3. Tidak ada shell bebas atau command builder yang bisa diubah pengguna; perintah adapter harus tetap.
4. Jangan menambah kemampuan eksploitasi, kredensial, persistence, evasion, destruktif, DoS, eksfiltrasi, atau lateral movement.
5. Target di luar scope harus tetap ditolak di prepare dan diulang di eksekusi.
6. Temuan dari scanner saja tidak boleh menjadi `Confirmed`; `Critical` hanya untuk temuan `Confirmed`.
7. Rahasia tidak boleh masuk arsip/laporan/draft (tetap diredaksi).
8. Disclosure tidak boleh dikirim otomatis; tidak ada klien email/HTTP keluar.
9. Klaim kompatibilitas runtime hanya untuk platform yang benar-benar diuji. Jangan menandai `runtime_verified=true` tanpa bukti eksekusi. Discovery yang terverifikasi dicatat terpisah (`runtime_note`, `integrations/manifest.yaml`) dan tidak boleh disebut sebagai verifikasi end-to-end.
10. Jangan memalsukan hasil tes, benchmark, atau validasi.
11. Integrasi AI (`integrations/`, `.opencode/`) tidak boleh melemahkan kebijakan di `integrations/core/ECHELON-CORE.md` dan binary `echelon`; agent/LLM tetap bukan lapisan penegakan.

## Alur Pengembangan

```powershell
cargo fmt
cargo check
cargo test
cargo clippy --all-targets
```

- Tes tidak boleh menjalankan scan jaringan nyata atau menghubungi layanan eksternal. Gunakan fixture di `tests/fixtures/` dan `tempfile::tempdir()`.
- Jalur tool di tes harus berupa penolakan policy, tool tidak tersedia, atau tidak diminta.
- Tambahkan unit test di modul yang diubah dan, untuk alur end-to-end, tes di `tests/fixtures_and_flow.rs` atau `tests/cli.rs`.
- Jangan commit direktori `archive/`, `target/`, atau data pengguna.

## Gaya Kode

- Rust edition 2024, `cargo fmt` default.
- Pesan error dalam bahasa Inggris (konsisten dengan kode); dokumentasi pengguna dalam bahasa Indonesia.
- Fungsionalitas baru harus memiliki jalur kegagalan yang tercatat (audit/limitations), bukan `unwrap()` pada input pengguna.

## Menambah Adapter Tool

1. Buat `src/integrations/<nama>.rs` dengan struct adapter yang mengimplementasikan `ToolAdapter`.
2. Perintah tetap, tanpa shell, target divalidasi `validate_target_arg`.
3. Parser murni `parse_<nama>_*` yang toleran terhadap output rusak; redaksi rahasia bila relevan.
4. Daftarkan di `default_adapters()` (`src/integrations/mod.rs`).
5. Tambahkan fixture di `tests/fixtures/` dan tes parser + tes command guard.
6. Perbarui `COMPATIBILITY.md`, `ARCHITECTURE.md`, dan README.

## Menambah Specialist

1. Buat modul di `src/specialists/`, gunakan `raw_finding` helper, lampirkan bukti sesuai jenis (`IndependentAnalysis` untuk analisis statis yang dapat dikonfirmasi, `PatternMatch` untuk heuristik, `ToolOutput` hanya dari tool).
2. Tambahkan task di `task_defs` pada `src/orchestrator.rs` dan handler di `collect_stage`.
3. Tambahkan skill Markdown + entri `skills/manifest.yaml`.

## Menambah / Mengubah Adapter Platform AI

1. Sumber kebijakan bersama ada di `integrations/core/ECHELON-CORE.md`; jangan
   membuat aturan yang bertentangan di adapter.
2. Skill universal ada di `integrations/skills/<id>/SKILL.md` dengan aturan
   frontmatter: `name` = nama folder, `description` ≤1024 karakter, file
   ≤256 KB. Setelah mengubah skill, jalankan ulang
   `integrations/openbot/install.ps1` dan `integrations/opencode/install.ps1`
   (dengan `-Force` untuk OpenCode) agar salinan terpasang ikut diperbarui.
3. Adapter OpenCode memakai format native `.opencode/agents/*.md` (frontmatter
   `description`, `mode`, `permissions`) dan `.opencode/commands/*.md`; jangan
   menyalin format OpenBot mentah-mentah.
4. Adapter OpenBot memakai home skill `~/.agents/skills/<slug>/SKILL.md` dan
   `AGENTS.md` per agent; jangan menulis `.openbot-managed.json` untuk skill
   buatan sendiri.
5. Perbarui `integrations/manifest.yaml`, `COMPATIBILITY.md`, README, dan
   `src/adapters/mod.rs` bila status verifikasi berubah. Jangan klaim
   `runtime_verified=true` tanpa eksekusi nyata end-to-end.

## Melaporkan Masalah

Sertakan langkah reproduksi, perilaku yang diharapkan vs aktual, dan output `echelon selfcheck` bila relevan. Untuk kerentanan keamanan, ikuti [SECURITY.md](SECURITY.md).
