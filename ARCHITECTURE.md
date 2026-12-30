# Arsitektur ECHELON SECURITY

Dokumen ini menjelaskan struktur kode, alur data, dan invarian keamanan yang ditegakkan di lapisan eksekusi. Semua nama modul dan fungsi di sini merujuk pada kode di `src/`.

## 1. Gambaran Modul

```
src/
  main.rs              CLI clap: init, config, scope, tools, research, assess, resume,
                       status, report, disclosure, validate, audit, platforms, skills, selfcheck
  lib.rs               Ekspor modul + VERSION / FRAMEWORK_NAME
  error.rs             EchelonError (InvalidInput, InvalidConfig, AuthorizationDenied,
                       PolicyDenied, Audit, Validation, NotFound, Io, Serialization, ...)
  core/
    config.rs          Config + validasi invarian keamanan; load/save YAML
    authorization.rs   Activity, PROHIBITED_OPERATIONS, AuthorizationContext, Scope,
                       AuthStore (archive/auth/*.yaml)
    policy.rs          PolicyEngine: check_prepare, check_assessment, check_operation, check_research
    audit.rs           AuditLog: JSONL append-only + SHA-256 hash chain + verifikasi
    validation.rs      EvidenceKind, Evidence, FindingStatus, Finding, Validator
    risk.rs            Severity, Exposure, AssetCriticality, assess_risk
    execution.rs       ExecutionEngine::run_tool (satu-satunya jalan menjalankan binary eksternal)
    workflow.rs        AssessmentKind, JobStatus, Stage, TaskStatus, TaskRecord, JobInputs,
                       AuthorizationSnapshot, Job
  integrations/
    mod.rs             ToolAdapter trait, RawFinding, ToolDetection, validate_target_arg, registry
    nmap.rs nuclei.rs zap.rs semgrep.rs trivy.rs gitleaks.rs
  intelligence/
    mod.rs             KnowledgeBase, katalog offline, impor tervalidasi, pencarian
    data/catalog.json  Katalog awal (OWASP, CWE, CVE, MITRE) — offline
  specialists/
    mod.rs             helper raw_finding
    web.rs             parser tangkapan header HTTP + temuan header/cookie
    api.rs             review statis OpenAPI/Swagger JSON
    source_code.rs     walk read-only + pola rahasia teredaksi + unsafe Rust
    evidence.rs        bundle evidence deterministik (SHA-256 atas evidence terurut)
    research.rs        lookup katalog -> Evidence
  reporting/mod.rs     render 5 jenis laporan + render_disclosure
  archive/mod.rs       persistensi job/laporan/draft, guard path (safe_id)
  adapters/mod.rs      profil platform + ekspor skill pack
  orchestrator.rs      perekat: prepare_job, run_job per stage, verifikasi job
skills/                11 skill Markdown + manifest.yaml (ekspor)
config/                contoh echelon.yaml + auth-example.yaml
integrations/          paket skill universal + adapter OpenBot & OpenCode
  core/ECHELON-CORE.md     identitas & kebijakan kanonik untuk semua adapter
  skills/echelon-*/       5 skill universal (SKILL.md)
  openbot/                agent/AGENTS.md + install.ps1
  opencode/               agents/, commands/, install.ps1
  <platform>/README.md    panduan manual untuk host lain
.opencode/             hasil instalasi adapter OpenCode (proyek)
tests/                 fixtures + fixtures_and_flow.rs + cli.rs
```

## 2. Alur Kerja Job

```
AssessRequest
   │
   ▼
prepare_job ── PolicyEngine::check_prepare (config.validate + auth.check)
   │              ├─ gagal → job status=Denied, stage=Done, disimpan, audit assessment_denied
   │              └─ ok    → job status=Planned, stage=Plan, disimpan, audit assessment_created
   ▼
run_job (loop berdasarkan job.stage)
   Plan     → task_defs(kind, target, inputs) + auth.check per task
   │          → bila semua task denied: status=Denied, stage=Done
   │          → else status=Running, stage=Collect
   Collect  → specialist statis atau ExecutionEngine::run_tool untuk task tool.*
   │          → tiap temuan dikonversi dengan Finding::from_raw (evidence tersemat)
   Validate → Validator::validate per temuan → Evidence "independent-validator"
   │          → refresh bundle (evidence-specialist)
   Risk     → assess_risk per temuan (konteks exposure/criticality dari bentuk target)
   Report   → reporting::render → archive/reports/<job>-<kind>.md
   │          → Evidence "reporting-specialist" → refresh bundle
   Done     → status=Completed, stage=Done
```

Setiap transisi tahap: `archive.save_job` lalu `audit.append("orchestrator", "stage_completed", ...)`. Kegagalan tahap Collect/Report → status `Failed`, alasan masuk `limitations`, stage `Done`.

`resume_job(job_id, approve_tools)` memuat job dari arsip dan melanjutkan dari `job.stage`. Job yang sudah `Done` tidak mengubah apa pun (no-op).

## 3. Gerbang Otorisasi & Policy

1. **`auth.check(activity, target, now)`** (`core/authorization.rs`):
   - status harus `Active`;
   - `valid_from <= now <= valid_until`;
   - activity harus di `scope.activities` dan tidak di `scope.excluded_activities`;
   - target harus cocok dengan scope sesuai bentuknya: host/domain (termasuk wildcard `*.example.com`), CIDR/IP, atau path lokal;
   - daftar exclusions menang atas allow-list;
   - error untuk target di luar scope memuat "outside the authorized scope".
2. **`PolicyEngine::check_prepare`**: `config.validate()` + `auth.check`. Sengaja **tidak** menerapkan gerbang active-testing/approval karena belum ada tool yang berjalan di tahap persiapan; ini membuat percobaan yang ditolak tetap tercatat sebagai record eksekusi.
3. **`PolicyEngine::check_assessment`** (dipanggil execution engine sebelum menjalankan tool): config valid, `auth.check` ulang, activity aktif butuh `allow_active_testing=true`, eksekusi tool butuh `human_approved` (`--approve-tools`) bila `require_human_approval`.
4. **`PolicyEngine::check_operation`**: menolak tag operasi di `PROHIBITED_OPERATIONS` (exploit, credential theft, persistence, evasion, destructive, DoS, exfiltration, lateral movement, privilege escalation, reverse shell, payload delivery, unauthorized access, autonomous exploitation, C2, dan variannya).

Konteks otorisasi diimpor lewat `scope import` (`AuthStore::import_file` → validasi struktur → simpan ke `archive/auth/<id>.yaml`). `AuthorizationSnapshot` disimpan di job agar laporan dapat menunjukkan scope yang berlaku saat job dibuat.

## 4. Execution Engine

`ExecutionEngine::run_tool(adapter, activity, target, auth, config, human_approved, audit)`:

- Menjalankan `adapter.build_command(target)` → argv tetap, **tanpa shell**, argumen target divalidasi `validate_target_arg` (menolak string kosong, awalan `-`, karakter kontrol).
- Selalu memanggil `PolicyEngine::check_assessment`; penolakan → `ExecutionRecord` dengan `permission_status=Denied`, `result=Denied`, `actual_command=None`, event `tool_execution_denied`.
- Jika lolos policy: `adapter.detect()`; tidak ada binary → `Unavailable` + event `tool_execution_unavailable`; ada → spawn, timeout sesuai `max_tool_runtime_secs` (kill bila lewat), parse output dengan parser adapter → `Success`/`Failed`.
- Setiap record memuat: id, tool, activity, target, requested_command, actual_command, permission_status, environment, result, exit_code, error, parsed_findings, durasi.
- Audit: `tool_execution_allowed`, `tool_execution_denied`, `tool_execution_unavailable`, `tool_execution_succeeded` / `tool_execution_failed`.

Tidak ada jalur lain di kode yang men-spawn proses eksternal (kecuali `--version` saat deteksi tool di `tools list`/`selfcheck` dan `Command` untuk spawn itu sendiri).

## 5. Bukti, Validasi, Risiko

### Evidence (`core/validation.rs`)

```rust
Evidence { id, kind, source, summary, content_hash, supports_finding, collected_at }
```

`content_hash` = SHA-256 isi. `EvidenceKind`: `ToolOutput`, `SourceCode`, `Configuration`, `Advisory`, `Cve`, `Cwe`, `Documentation`, `IndependentAnalysis`, `SafeVerification`, `PatternMatch`. Hanya `SourceCode | Configuration | IndependentAnalysis | SafeVerification` yang `can_confirm()`.

### Validator

Aturan yang diterapkan pada tiap `Finding`:

| Kondisi bukti | Status |
|---|---|
| Tidak ada bukti | `NeedsReview` |
| Ada bukti `refuting` (tidak mendukung) | `FalsePositive` |
| Bukti saling bertentangan (ada yang mendukung dan menolak) | `NeedsReview` |
| Bukti `can_confirm()` + minimal satu referensi | `Confirmed` |
| Bukti non-pendukung lainnya (mis. hanya `ToolOutput`/`PatternMatch`) | `Likely` |
| Tidak ada bukti pendukung sama sekali | `NeedsReview` |
| `informational=true` | selalu `Informational` |

Validator juga mencatat `verification_history` (sebelum/sesudah, aktor, catatan). `Finding::from_raw` mengonversi `RawFinding` dari specialist/tool menjadi `Finding` dengan evidence awal.

### Risk (`core/risk.rs`)

- Skor dasar: CVSS jika diberikan; jika tidak, label scanner diperlakukan sebagai input **tidak tepercaya** (bukan kesimpulan).
- Penyesuaian: exposure (`Local`, `Internal`, `InternetFacing`) dan asset criticality (`Low`, `Medium`, `High`).
- Temuan yang belum `Confirmed` dibatasi maksimal `High`; `Critical` hanya mungkin bila `Confirmed`.
- `FalsePositive` dan `Informational` → skor 0 / `Informational`.
- Output: `severity`, `confidence` (0–100, terpisah), `rationale`, `factors`.

Konteks exposure/criticality diturunkan hanya dari bentuk target: path lokal/loopback → `Local`; IP privat → `Internal`; URL/host publik → `InternetFacing`; criticality default `Medium`.

### Evidence bundle

`specialists::evidence::bundle_evidence` menghitung digest deterministik atas evidence yang diurutkan; bundle disimpan sebagai `Evidence` dengan `source = "evidence-specialist"`. `Orchestrator::verify_job` menghitung ulang dari evidence non-bundle dan membandingkan digest; ketidakcocokan → error `Validation` ("bundle digest mismatch"). Ini mendeteksi perubahan pada hash bukti di arsip job.

## 6. Audit Log (`core/audit.rs`)

- File JSONL; tiap entri: `seq`, `timestamp`, `actor`, `action`, `target`, `details`, `prev_hash`, `hash`.
- `hash = SHA-256(prev_hash || isi entri)`; entri pertama memakai `prev_hash = "0"*64` (genesis).
- `AuditLog::open` memverifikasi seluruh rantai saat dibuka; entri yang diubah/dihapus/hilang menyebabkan error. Karena `Orchestrator::open` membuka audit lebih dulu, perintah yang membutuhkan arsip gagal tertutup saat rantai rusak.
- `audit verify` mencetak "audit chain OK" atau keluar dengan kode 3.

## 7. Integrasi Tool (`integrations/`)

`ToolAdapter` trait:

```rust
fn id(&self) -> &'static str;
fn display_name(&self) -> &'static str;
fn binary(&self) -> &'static str;
fn description(&self) -> &'static str;
fn activity(&self) -> Activity;
fn version_args(&self) -> Vec<&'static str>;
fn build_command(&self, target: &str) -> Result<Vec<String>>;
fn parse_output(&self, output: &str) -> Vec<RawFinding>;
fn detect(&self) -> ToolDetection;   // which + version_args
```

Perintah tetap per adapter (daftar argv lengkap, tanpa shell):

| id | Perintah |
|---|---|
| `nmap` | `nmap -sV --version-light -T3 -oX - <target>` |
| `nuclei` | `nuclei -u <target> -jsonl -silent -severity info,low,medium,high,critical` |
| `zap` | `zap-baseline.py -t <target> -J -` (laporan JSON baseline ditulis ke stdout) |
| `semgrep` | `semgrep --json --config auto --quiet <target>` |
| `trivy` | `trivy fs --format json --quiet <target>` |
| `gitleaks` | `gitleaks detect --source <target> --report-format json --report-path - --no-banner` |

Detail flag aktual ada di masing-masing file `src/integrations/*.rs` dan diuji oleh unit test masing-masing (perintah tidak dapat diubah pengguna; target divalidasi).

## 8. Specialist

- **web.rs**: parser menangani status line, header berlanjut (folded), redirect block, output gaya `curl -D`; menghasilkan temuan untuk CSP hilang, HSTS hilang (pada HTTPS), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server`/`X-Powered-By` yang membocorkan versi, serta atribut cookie (`Secure`, `HttpOnly`, `SameSite`). Bukti: `IndependentAnalysis` dengan referensi.
- **api.rs**: review OpenAPI JSON: server `http://`, security scheme `apiKey` di query, security global kosong, dll. Bukti: `IndependentAnalysis` + referensi.
- **source_code.rs**: walk read-only dengan batas ukuran file; pola AWS access key id, GitHub token, blok private key, assignment rahasia generik (heuristik → `PatternMatch`, maksimal `Likely`), `unsafe` Rust (informasional). Nilai rahasia diredaksi sebelum masuk temuan/evidence.
- **research.rs**: query katalog lokal → `ResearchOutput { entries, evidence }`; tidak ada jaringan.

## 9. Laporan (`reporting/mod.rs`)

`render(job, kind)` untuk `simple`, `technical`, `bounty`, `enterprise`, `research`. Semua laporan memuat metadata job, ringkasan status, dan (kecuali `simple` yang diringkas) scope, metodologi/tugas, record eksekusi, detail temuan per status, limitasi, register bukti, catatan audit. Temuan diurutkan berdasarkan severity → confidence → id. `bounty` menyisipkan `disclosure_body`; `render_disclosure` menghasilkan draft berdiri sendiri; keduanya ditandai `DRAFT — NOT SENT`.

## 10. Platform & Skill Export (`adapters/mod.rs`)

- `IntegrationMode`: `NativeCli`, `NativeAgent`, `AdapterPackage`,
  `SkillExport`, `ManualSetup`.
- Profil: `echelon-cli` (`NativeCli`, `runtime_verified=true`); `opencode`
  (`NativeAgent`), `openbot` (`AdapterPackage`), `claude-code`/`antigravity`/
  `generic` (`SkillExport`), `chatgpt` (`ManualSetup`) — semuanya
  `runtime_verified=false` karena tidak dijalankan end-to-end. Catatan
  `runtime_note` menjelaskan apa yang benar-benar diverifikasi (mis. discovery
  OpenCode, validasi file home skill OpenBot).
- `export_skill_pack(skills_dir, out_dir, platform)` menyalin `*.md`/`*.yaml`/
  `*.yml` dan menulis `ECHELON-EXPORT.md` yang menyatakan mode integrasi dan
  status verifikasi runtime apa adanya.

## 11. Integrasi AI (`integrations/`)

- **Satu sumber kebijakan**: `integrations/core/ECHELON-CORE.md`; kelima
  skill universal (`echelon-security`, `echelon-web-api-review`,
  `echelon-source-review`, `echelon-network-inventory`,
  `echelon-evidence-reporting`) memuat aturan non-negosiabel yang sama dan
  merujuk kontrak CLI yang sama.
- **OpenCode (native agent)**: `integrations/opencode/agents/*.md` (1 primary,
  3 subagent) + `commands/start.md`, `commands/echelon-report.md` +
  `install.ps1` yang menyalin agents/commands/skills ke `.opencode/` proyek.
  Permission memakai daftar `{action, resource, effect}`: `deny *`, lalu allow
  hanya `read`/`glob`/`grep`, `skill echelon-*`, `subagent echelon-*`, dan
  `shell` yang diawali `echelon ` / `echelon.exe ` (plus `cargo run --` dengan
  `ask`). Edit/webfetch/websearch/shell lain ditolak.
- **OpenBot (adapter package)**: `integrations/openbot/agent/AGENTS.md`
  (identitas + aturan + alur) dan `install.ps1` yang menyalin
  `integrations/skills/echelon-*` ke `~/.agents/skills/` — lokasi home-skill
  yang dibaca OpenBot 0.95.0 (`HOME_SKILL_FOLDER = ".agents/skills"`).
- **Bukan lapisan keamanan**: semua instruksi/agent hanya antarmuka. Penegakan
  tetap di `PolicyEngine`, `AuthStore`, `ExecutionEngine`, dan audit chain.
- **Verifikasi**: lihat `COMPATIBILITY.md` dan `RELEASE_CHECKLIST.md` untuk
  status aktual (discovery OpenCode terverifikasi; pemuatan sesi OpenBot dan
  sesi model penuh belum).

## 12. Invarian Keamanan yang Diuji

- `require_human_approval=false` atau `allow_auto_install=true` ditolak `Config::validate`.
- Target di luar scope → job `Denied`, tanpa temuan, tanpa record eksekusi.
- Tool aktif dengan `allow_active_testing=false` → record `Denied` tanpa `actual_command`, walaupun `--approve-tools`.
- `--run-tools` tidak diberikan → tidak ada record eksekusi, limitasi menyatakan tool tidak dijalankan.
- Output `gitleaks` diredaksi sebelum masuk arsip; rahasia tidak muncul di job/report.
- Perubahan entri audit → rantai tidak valid dan `Orchestrator::open` gagal.
- Perubahan hash bukti di job → `verify_job` gagal dengan "bundle digest mismatch".
- Parser tool tidak percaya output rusak (toleran, mengabaikan baris invalid).
