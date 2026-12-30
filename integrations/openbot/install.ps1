# ECHELON SECURITY — OpenBot installer (PowerShell).
#
# Installs the Echelon home skills into the directory OpenBot scans for user
# skills (%USERPROFILE%\.agents\skills\<slug>\SKILL.md) and optionally writes
# the Echelon agent instructions into one OpenBot agent workspace.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File integrations\openbot\install.ps1
#   powershell -ExecutionPolicy Bypass -File integrations\openbot\install.ps1 -AgentDir "$HOME\OpenBot\Agents\agent-<id>"
#
# The script never overwrites existing unrelated skills. Echelon skill folders
# are replaced only when -Force is given.

param(
    [string]$SkillsTarget = (Join-Path $HOME ".agents\skills"),
    [string]$AgentDir = "",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$skillsSrc = Join-Path (Split-Path -Parent $here) "skills"
$agentSrc = Join-Path $here "agent\AGENTS.md"

if (-not (Test-Path $skillsSrc)) { throw "Skills source not found: $skillsSrc" }
New-Item -ItemType Directory -Force -Path $SkillsTarget | Out-Null

$installed = @()
$skipped = @()
Get-ChildItem -Directory $skillsSrc | Where-Object { $_.Name -like "echelon-*" } | ForEach-Object {
    $dest = Join-Path $SkillsTarget $_.Name
    if ((Test-Path $dest) -and -not $Force) {
        $skipped += $_.Name
        return
    }
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    Copy-Item -Recurse -Path $_.FullName -Destination $dest
    $installed += $_.Name
}

Write-Output ("Skills target : " + $SkillsTarget)
Write-Output ("Installed     : " + (($installed | Sort-Object) -join ", "))
if ($skipped.Count -gt 0) {
    Write-Output ("Skipped (exists; use -Force to replace): " + (($skipped | Sort-Object) -join ", "))
}

if ($AgentDir -ne "") {
    if (-not (Test-Path $AgentDir)) { throw "Agent directory not found: $AgentDir" }
    $agentDest = Join-Path $AgentDir "AGENTS.md"
    if (Test-Path $agentDest) {
        $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
        $backup = Join-Path $AgentDir ("AGENTS.md.bak-" + $stamp)
        Copy-Item -Path $agentDest -Destination $backup
        Write-Output ("Backup        : " + $backup)
    }
    Copy-Item -Path $agentSrc -Destination $agentDest -Force
    Write-Output ("Agent file    : " + $agentDest)
}

Write-Output "Restart or reopen the OpenBot chat so the new home skills are listed."
