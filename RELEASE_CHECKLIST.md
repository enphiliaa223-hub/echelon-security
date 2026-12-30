# Release Checklist — ECHELON SECURITY v0.1.0

Checklist persiapan publikasi. Versi tetap `0.1.0`; paket integrasi AI bukan
rilis core baru. Hasil aktual verifikasi dicatat di bagian akhir.

## 1. Kode & Build

- [x] Implementasi Rust yang ada dipertahankan (tidak ada modul yang dihapus).
- [x] `cargo fmt --check` bersih.
- [x] `cargo build --release` sukses.
- [x] `cargo test` lulus (83 unit + 9 integrasi + 1 CLI = 93 tes).
- [x] `cargo clippy --all-targets` selesai tanpa error (peringatan gaya tersisa).
- [x] CLI startup: `echelon --version`, `--help`, `platforms`, `tools list`,
      `selfcheck` dijalankan.

## 2. Integrasi AI

- [x] Sumber kebijakan kanonik: `integrations/core/ECHELON-CORE.md`.
- [x] 5 skill universal di `integrations/skills/echelon-*/SKILL.md`.
- [x] Adapter OpenCode (agents, commands, installer) + `.opencode/` terpasang.
- [x] Adapter OpenBot (AGENTS.md, installer) + home skill terpasang di
      `%USERPROFILE%\.agents\skills\echelon-*`.
- [x] OpenCode discovery diverifikasi: `opencode debug agents` memuat `echelon`
      + 3 subagent; skill `echelon-*` terdaftar di sesi OpenCode.
- [ ] OpenCode end-to-end (sesi model penuh `/start` → CLI → laporan):
      **NOT VERIFIED**.
- [x] File home skill OpenBot lolos aturan parser OpenBot 0.95.0.
- [ ] Pemuatan skill di sesi OpenBot: **NOT VERIFIED** (otomasi/Local scripts
      belum aktif, exit 5).
- [ ] Adapter Claude Code / ChatGPT / Antigravity / generic: **NOT VERIFIED**
      (panduan manual/ekspor saja).
- [x] Konfigurasi global OpenCode (`~/.config/opencode`) tidak diubah;
      `opencode debug config` tetap menampilkan dokumen global yang sama.

## 3. Dokumentasi

- [x] `README.md` memuat 19 bagian yang diminta (branding sampai roadmap).
- [x] Badge hanya yang akurat (versi, lisensi, edition Rust); tidak ada badge
      CI/statistik fiktif.
- [x] `LICENSE` (MIT), `CHANGELOG.md` (0.1.0 dipertahankan), `ARCHITECTURE.md`,
      `COMPATIBILITY.md`, `SECURITY.md`, `CONTRIBUTING.md` konsisten.
- [x] `integrations/README.md`, `integrations/manifest.yaml`, README per
      platform.
- [x] `RELEASE_CHECKLIST.md` (dokumen ini).

## 4. Keamanan Sebelum Publikasi

- [x] Tidak ada API key, token, password, atau private key nyata di repositori.
- [x] Fixture rahasia sintetis di `tests/fixtures/` ditinjau: hanya contoh
      terdokumentasi (`AKIAIOSFODNN7EXAMPLE`, token GitHub palsu, blok private
      key palsu) yang dipakai untuk menguji redaksi; bukan kredensial nyata.
- [x] Tidak ada path absolut mesin pengembang di file yang di-commit.
- [x] Tidak ada log sensitif, file sementara, `archive/`, atau `target/` di
      repositori.
- [x] `.gitignore` mencakup `/target`, `/archive`, `*.tmp`,
      `auth-template.yaml`.
- [x] Tidak ada data asesmen pribadi.

## 5. Git & GitHub

- [x] `git init` dan commit lokal dibuat setelah review `git status`.
- [x] Remote GitHub dibuat dan diverifikasi:
      `origin = https://github.com/enphiliaa223-hub/echelon-security.git` (publik).
- [x] Push ke GitHub: branch `main` = `origin/main`.
- [x] Deskripsi dan 11 topik repo diatur.
- [ ] GitHub Release/tag `v0.1.0` belum dibuat (opsional, menunggu permintaan).

## Hasil Verifikasi Aktual (30 Desember 2026, Windows)

| Komponen | Status | Bukti |
|---|---|---|
| Rust core | Dipertahankan | Hanya `src/adapters/mod.rs` (klasifikasi mode + catatan) dan format `src/main.rs` yang berubah; logika core tidak diubah. |
| Build rilis | Terverifikasi | `cargo build --release` exit 0. |
| Tes | Terverifikasi | `cargo test`: 83 lib + 1 CLI + 9 integrasi lulus, 0 gagal. |
| Format | Terverifikasi | `cargo fmt --check` exit 0. |
| Clippy | Terverifikasi | `cargo clippy --all-targets` exit 0; peringatan gaya tersisa (tidak ada error). |
| OpenBot | Parsial | File terpasang & lolos aturan parser OpenBot 0.95.0; pemuatan sesi **NOT VERIFIED**. |
| OpenCode | Parsial | Discovery agent/skill terverifikasi pada `opencode v2.0.26`; sesi model penuh dan eksekusi command **NOT VERIFIED**. |
| Paket universal | Tervalidasi | 5 skill lolos validasi frontmatter; manifes YAML valid; installer dijalankan. |
| Secret scan | Ditinjau | Lihat bagian 4 dan laporan rilis. |
| GitHub | Dipublikasikan (publik) | `https://github.com/enphiliaa223-hub/echelon-security`; branch `main`; 11 topik; lisensi terdeteksi MIT; commit awal `74b9266`; GitHub Release belum dibuat. |
