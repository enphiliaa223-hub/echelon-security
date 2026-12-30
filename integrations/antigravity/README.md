# Antigravity (skill export / manual setup)

Status: **NOT VERIFIED**. Runtime Antigravity tidak dijalankan atau diuji di
lingkungan ini; tidak ada file yang dipasang.

## Cara memakai (manual)

1. Ekspor paket: `echelon skills export --platform antigravity --out <dir>`
   atau salin folder `integrations/skills/echelon-*`.
2. Tempatkan skill sesuai dokumentasi Antigravity versi Anda dan sesuaikan
   path/instruksi bila diperlukan.
3. Gunakan `integrations/core/ECHELON-CORE.md` sebagai bahan aturan agent.
4. Pastikan `echelon` tersedia di terminal yang dapat dipanggil agent.

## Batasan

- Tidak ada installer otomatis; tidak ada klaim kompatibilitas runtime.
- Penegakan otorisasi/policy tetap di binary `echelon`. Agent tidak boleh
  mensimulasikan hasil CLI atau menganggap instruksi agent sebagai otorisasi.
