# ECHELON SECURITY — OpenCode project installer (PowerShell).
#
# Copies the native OpenCode adapter (agents, commands, skills) from
# integrations/opencode and integrations/skills into <ProjectRoot>\.opencode.
# It does not modify global OpenCode configuration (~/.config/opencode).
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File integrations\opencode\install.ps1
#   powershell -ExecutionPolicy Bypass -File integrations\opencode\install.ps1 -ProjectRoot "C:\path\to\workspace" -Force

param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$src = $PSScriptRoot
$skillsSrc = Join-Path (Split-Path -Parent $src) "skills"
$target = Join-Path $ProjectRoot ".opencode"

if (-not (Test-Path $skillsSrc)) { throw "Skills source not found: $skillsSrc" }
New-Item -ItemType Directory -Force -Path $target | Out-Null

function Copy-Tree([string]$from, [string]$to, [string]$label) {
    $count = 0
    Get-ChildItem -Recurse -File $from | ForEach-Object {
        $rel = $_.FullName.Substring($from.Length).TrimStart('\', '/')
        $dest = Join-Path $to $rel
        $destDir = Split-Path -Parent $dest
        New-Item -ItemType Directory -Force -Path $destDir | Out-Null
        if ((Test-Path $dest) -and -not $Force) {
            $existing = Get-Content -Raw $dest -ErrorAction SilentlyContinue
            $incoming = Get-Content -Raw $_.FullName
            if ($existing -ne $incoming) { throw "Refusing to overwrite existing file: $dest (use -Force)" }
            return
        }
        Copy-Item -Path $_.FullName -Destination $dest -Force
        $count++
    }
    Write-Output ("{0,-8}: {1} file(s) -> {2}" -f $label, $count, $to)
}

Copy-Tree (Join-Path $src "agents")   (Join-Path $target "agents")   "agents"
Copy-Tree (Join-Path $src "commands") (Join-Path $target "commands") "commands"
Copy-Tree $skillsSrc                  (Join-Path $target "skills")   "skills"

Write-Output ("OpenCode project integration installed at " + $target)
Write-Output "Verify with: opencode debug agents   (look for id 'echelon')"
