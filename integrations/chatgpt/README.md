# ChatGPT (manual setup / panduan)

Status: **NOT VERIFIED** dan **tidak mendukung eksekusi lokal** dari paket ini.

ChatGPT adalah host percakapan dan tidak menjalankan binary `echelon` secara
lokal. Gunakan isi berikut sebagai bahan instruksi/panduan bila Anda ingin
membantu pengguna merencanakan asesmen; jangan pernah mengklaim bahwa CLI
sudah dijalankan.

1. Tempel isi `integrations/core/ECHELON-CORE.md` (atau ringkasannya) sebagai
   instruksi kustom/Project instructions.
2. Pengguna menjalankan sendiri perintah `echelon` di terminal lokal dan
   menempelkan output aslinya.
3. Agent hanya boleh menafsirkan output yang diberikan pengguna; tidak boleh
   mengarang bukti, hash, temuan, atau status validasi.

Alternatif: ekspor `echelon skills export --platform chatgpt --out <dir>` dan
unggah file Markdown/YAML sebagai referensi pengetahuan.

Batasan: tanpa eksekusi `echelon`, tidak ada penegakan otorisasi runtime dari
sisi ChatGPT; penegakan tetap terjadi saat pengguna menjalankan CLI.
