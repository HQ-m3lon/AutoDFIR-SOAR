$ErrorActionPreference = "Stop"

$StagingRoot = "C:\DFIR_Staging"
$LogFile = Join-Path $StagingRoot "triage_execution.log"
$RuleNames = @(
    "AutoDFIR-Allow-Wazuh-1514-Out",
    "AutoDFIR-Allow-Wazuh-1515-Out",
    "AutoDFIR-Allow-DFIR-8000-Out"
)

function Write-UnisolateLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [string]$Level = "INFO"
    )

    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$timestamp] [$Level] $Message"
    Write-Output $line
    try {
        if (-not (Test-Path -LiteralPath $StagingRoot)) {
            New-Item -ItemType Directory -Path $StagingRoot -Force | Out-Null
        }
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    }
    catch {
        Write-Warning "Could not append to ${LogFile}: $($_.Exception.Message)"
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "dfir-unisolate.ps1 must be run with Administrator privileges."
    exit 1
}

try {
    foreach ($ruleName in $RuleNames) {
        & netsh.exe advfirewall firewall delete rule name="$ruleName" 2>&1 | Out-Null
        Write-UnisolateLog -Message "Removed firewall rule (if present): $ruleName"
    }

    try {
        Remove-NetFirewallRule -DisplayName "AutoDFIR-*" -ErrorAction SilentlyContinue
    }
    catch {
        Write-UnisolateLog -Message "Remove-NetFirewallRule cleanup warning: $($_.Exception.Message)" -Level "WARN"
    }

    $policyOut = & netsh.exe advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to restore default firewall policy: $($policyOut -join ' ')"
    }

    Write-UnisolateLog -Message "Restored Windows Firewall policy to blockinbound,allowoutbound on all profiles."
    Write-Output ""
    & netsh.exe advfirewall show allprofiles
    exit 0
}
catch {
    Write-UnisolateLog -Message "Unisolate failed: $($_.Exception.Message)" -Level "ERROR"
    exit 1
}
