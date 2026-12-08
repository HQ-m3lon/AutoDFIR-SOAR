$ErrorActionPreference = "Continue"

$SocServerIp = "192.168.99.10"
$DfirUploadUrl = "http://${SocServerIp}:8000/upload"
$StagingRoot = "C:\DFIR_Staging"
$ProcdumpPath = "C:\DFIR_Tools\procdump64.exe"
$LogFile = Join-Path $StagingRoot "triage_execution.log"
$FirewallRulePrefix = "AutoDFIR"
$MaxUploadRetries = 3
$MaxPrefetchFiles = 20

function Write-TriageLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR")]
        [string]$Level = "INFO"
    )

    try {
        if (-not (Test-Path -LiteralPath $StagingRoot)) {
            New-Item -ItemType Directory -Path $StagingRoot -Force | Out-Null
        }
        $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        $line = "[$timestamp] [$Level] $Message"
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    }
    catch {
        Write-Error "Failed to write triage log: $($_.Exception.Message)"
    }
}

function Invoke-NetshCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $output = & netsh.exe @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $outputText = ($output | ForEach-Object { $_.ToString().Trim() }) -join " | "
    if ($exitCode -ne 0) {
        throw "netsh $($Arguments -join ' ') failed (exit $exitCode): $outputText"
    }
    return $outputText
}

function Enable-SelectiveContainment {
    param(
        [Parameter(Mandatory = $true)]
        [string]$AllowedIp,
        [Parameter(Mandatory = $true)]
        [string]$RulePrefix
    )

    $allowRules = @(
        @{ Name = "$RulePrefix-Allow-Wazuh-1514-Out"; Port = "1514" },
        @{ Name = "$RulePrefix-Allow-Wazuh-1515-Out"; Port = "1515" },
        @{ Name = "$RulePrefix-Allow-DFIR-8000-Out"; Port = "8000" }
    )

    foreach ($rule in $allowRules) {
        try {
            & netsh.exe advfirewall firewall delete rule name="$($rule.Name)" 2>&1 | Out-Null
        }
        catch {
        }

        $addArgs = @(
            "advfirewall", "firewall", "add", "rule",
            "name=$($rule.Name)",
            "dir=out",
            "action=allow",
            "protocol=TCP",
            "remoteip=$AllowedIp",
            "remoteport=$($rule.Port)",
            "profile=any"
        )
        $res = Invoke-NetshCommand -Arguments $addArgs
        Write-TriageLog -Message "Added allow rule $($rule.Name) -> ${AllowedIp}:$($rule.Port) ($res)"
    }

    $stateRes = Invoke-NetshCommand -Arguments @("advfirewall", "set", "allprofiles", "state", "on")
    Write-TriageLog -Message "Enabled Windows Firewall on all profiles ($stateRes)"

    $policyRes = Invoke-NetshCommand -Arguments @("advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound")
    Write-TriageLog -Message "Applied selective containment policy blockinbound,blockoutbound ($policyRes)"
}

function Export-RegistryRunKeys {
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )

    $keyPaths = New-Object System.Collections.Generic.List[string]
    $basePaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    foreach ($bp in $basePaths) {
        $keyPaths.Add($bp)
    }

    try {
        $userHives = Get-ChildItem -Path "Registry::HKEY_USERS" -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^S-1-5-21-' -and $_.PSChildName -notmatch '_Classes$' }
        foreach ($hive in $userHives) {
            $keyPaths.Add("Registry::HKEY_USERS\$($hive.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
            $keyPaths.Add("Registry::HKEY_USERS\$($hive.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")
        }
    }
    catch {
        Write-TriageLog -Message "Failed to enumerate HKEY_USERS hives: $($_.Exception.Message)" -Level "WARN"
    }

    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($kp in $keyPaths) {
        $lines.Add("=== $kp ===")
        if (-not (Test-Path -LiteralPath $kp)) {
            $lines.Add("(Key not present)")
            $lines.Add("")
            continue
        }

        try {
            $item = Get-Item -LiteralPath $kp -ErrorAction Stop
            $valueNames = $item.GetValueNames()
            if (-not $valueNames -or $valueNames.Count -eq 0) {
                $lines.Add("(No values)")
            }
            else {
                foreach ($vn in $valueNames) {
                    $displayName = if ([string]::IsNullOrEmpty($vn)) { "(Default)" } else { $vn }
                    $val = $item.GetValue($vn, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $lines.Add("$displayName = $val")
                }
            }
        }
        catch {
            $lines.Add("ERROR reading key: $($_.Exception.Message)")
        }
        $lines.Add("")
    }

    Set-Content -LiteralPath $OutputPath -Value $lines -Encoding UTF8
}

function Send-EvidencePackage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$UploadUrl,
        [Parameter(Mandatory = $true)]
        [string]$ZipPath,
        [Parameter(Mandatory = $true)]
        [string]$Sha256,
        [Parameter(Mandatory = $true)]
        [string]$Hostname,
        [Parameter(Mandatory = $true)]
        [string]$RuleId,
        [Parameter(Mandatory = $true)]
        [string]$TargetPid,
        [int]$MaxRetries = 3
    )

    Add-Type -AssemblyName System.Net.Http

    $handler = New-Object System.Net.Http.HttpClientHandler
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(180)

    try {
        for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
            $multipart = $null
            $fileStream = $null
            $fileContent = $null
            $response = $null

            try {
                $multipart = New-Object System.Net.Http.MultipartFormDataContent
                $multipart.Add((New-Object System.Net.Http.StringContent($Sha256)), "sha256")
                $multipart.Add((New-Object System.Net.Http.StringContent($Hostname)), "hostname")
                $multipart.Add((New-Object System.Net.Http.StringContent($RuleId)), "rule_id")
                $multipart.Add((New-Object System.Net.Http.StringContent($TargetPid)), "target_pid")

                $fileStream = [System.IO.File]::OpenRead($ZipPath)
                $fileContent = New-Object System.Net.Http.StreamContent($fileStream)
                $fileContent.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse("application/zip")
                $multipart.Add($fileContent, "file", [System.IO.Path]::GetFileName($ZipPath))

                Write-TriageLog -Message "Uploading evidence package attempt $attempt/$MaxRetries to $UploadUrl"
                $response = $client.PostAsync($UploadUrl, $multipart).GetAwaiter().GetResult()
                $respBody = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()

                if ($response.IsSuccessStatusCode) {
                    Write-TriageLog -Message "Upload succeeded (HTTP $([int]$response.StatusCode)): $respBody"
                    return $true
                }

                Write-TriageLog -Message "Upload attempt $attempt returned HTTP $([int]$response.StatusCode): $respBody" -Level "WARN"
            }
            catch {
                Write-TriageLog -Message "Upload attempt $attempt failed: $($_.Exception.Message)" -Level "WARN"
            }
            finally {
                if ($response) { $response.Dispose() }
                if ($fileContent) { $fileContent.Dispose() }
                if ($fileStream) { $fileStream.Dispose() }
                if ($multipart) { $multipart.Dispose() }
            }

            if ($attempt -lt $MaxRetries) {
                Start-Sleep -Seconds (5 * $attempt)
            }
        }
    }
    finally {
        $client.Dispose()
        $handler.Dispose()
    }

    return $false
}

Write-TriageLog -Message "AutoDFIR Active Response wrapper invoked."

$rawInput = $null
try {
    $stdinStream = [Console]::OpenStandardInput()
    $reader = New-Object System.IO.StreamReader($stdinStream, [System.Text.Encoding]::UTF8)
    $rawInput = $reader.ReadLine()
}
catch {
    Write-TriageLog -Message "Failed reading STDIN from Wazuh: $($_.Exception.Message)" -Level "ERROR"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($rawInput)) {
    Write-TriageLog -Message "Empty STDIN payload received; exiting." -Level "WARN"
    exit 0
}

try {
    $payload = $rawInput | ConvertFrom-Json -ErrorAction Stop
}
catch {
    Write-TriageLog -Message "Invalid JSON payload on STDIN: $($_.Exception.Message)" -Level "ERROR"
    exit 1
}

$arCommand = [string]$payload.command
if ($arCommand -ne "add") {
    Write-TriageLog -Message "Ignoring Active Response command '$arCommand' (only 'add' is handled)."
    exit 0
}

$alert = $payload.parameters.alert
$ruleId = if ($alert.rule.id) { [string]$alert.rule.id } else { "unknown" }
$ruleDesc = if ($alert.rule.description) { [string]$alert.rule.description } else { "unknown" }
$agentName = if ($alert.agent.name) { [string]$alert.agent.name } else { $env:COMPUTERNAME }
$hostname = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { $agentName }

$rawPid = $null
if ($alert.data -and $alert.data.win -and $alert.data.win.eventdata) {
    $rawPid = [string]$alert.data.win.eventdata.processId
    $targetImage = [string]$alert.data.win.eventdata.image
    $targetCmdLine = [string]$alert.data.win.eventdata.commandLine
}
else {
    $targetImage = ""
    $targetCmdLine = ""
}

$targetPid = 0
$hasValidPid = [int]::TryParse($rawPid, [ref]$targetPid) -and ($targetPid -gt 0)
$targetPidStr = if ($hasValidPid) { [string]$targetPid } else { "unknown" }

Write-TriageLog -Message "Alert parsed: Host=$hostname Agent=$agentName RuleId=$ruleId PID=$targetPidStr Desc='$ruleDesc'"

$containmentStatus = "NOT_APPLIED"
try {
    Enable-SelectiveContainment -AllowedIp $SocServerIp -RulePrefix $FirewallRulePrefix
    $containmentStatus = "ISOLATED_ALLOW_$SocServerIp"
}
catch {
    $containmentStatus = "FAILED: $($_.Exception.Message)"
    Write-TriageLog -Message "Selective containment failed: $($_.Exception.Message)" -Level "ERROR"
}

$timestampTag = (Get-Date).ToString("yyyyMMdd_HHmmss")
$safeHostname = ($hostname -replace '[^A-Za-z0-9._-]', '_')
$caseName = "Case_${safeHostname}_${timestampTag}"
$caseDir = Join-Path $StagingRoot $caseName
if (Test-Path -LiteralPath $caseDir) {
    $caseName = "${caseName}_${targetPidStr}"
    $caseDir = Join-Path $StagingRoot $caseName
}

try {
    New-Item -ItemType Directory -Path $caseDir -Force | Out-Null
    Write-TriageLog -Message "Created staging case directory: $caseDir"
}
catch {
    Write-TriageLog -Message "Failed to create case directory ${caseDir}: $($_.Exception.Message)" -Level "ERROR"
    exit 1
}

$warnings = New-Object System.Collections.Generic.List[string]

try {
    $alertPath = Join-Path $caseDir "alert.json"
    Set-Content -LiteralPath $alertPath -Value $rawInput -Encoding UTF8
}
catch {
    $msg = "Failed to save alert.json: $($_.Exception.Message)"
    $warnings.Add($msg)
    Write-TriageLog -Message $msg -Level "WARN"
}

$procdumpStatus = "SKIPPED"
if (-not $hasValidPid) {
    $procdumpStatus = "SKIPPED_INVALID_PID ($rawPid)"
    Write-TriageLog -Message "ProcDump skipped: invalid PID '$rawPid'." -Level "WARN"
}
elseif (-not (Test-Path -LiteralPath $ProcdumpPath)) {
    $procdumpStatus = "FAILED_TOOL_MISSING ($ProcdumpPath)"
    Write-TriageLog -Message "ProcDump binary not found at $ProcdumpPath" -Level "ERROR"
}
else {
    $targetProc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if (-not $targetProc) {
        $procdumpStatus = "PROCESS_EXITED (PID $targetPid already terminated before capture)"
        Write-TriageLog -Message "Target PID $targetPid is no longer running; skipping memory dump." -Level "WARN"
    }
    else {
        $dumpPath = Join-Path $caseDir "proc_${targetPid}.dmp"
        $pdOutPath = Join-Path $caseDir "procdump_stdout.log"
        $pdErrPath = Join-Path $caseDir "procdump_stderr.log"
        try {
            Write-TriageLog -Message "Running ProcDump on PID $targetPid -> $dumpPath"
            $pdProc = Start-Process -FilePath $ProcdumpPath `
                -ArgumentList @("-accepteula", "-ma", "$targetPid", $dumpPath) `
                -NoNewWindow -Wait -PassThru `
                -RedirectStandardOutput $pdOutPath `
                -RedirectStandardError $pdErrPath

            if (Test-Path -LiteralPath $dumpPath) {
                $dumpSize = (Get-Item -LiteralPath $dumpPath).Length
                if ($dumpSize -gt 0) {
                    $procdumpStatus = "SUCCESS ($dumpSize bytes, exit=$($pdProc.ExitCode))"
                    Write-TriageLog -Message "ProcDump succeeded: $dumpPath ($dumpSize bytes)"
                }
                else {
                    $procdumpStatus = "FAILED_EMPTY_DUMP (exit=$($pdProc.ExitCode))"
                    Write-TriageLog -Message "ProcDump created empty dump file (exit=$($pdProc.ExitCode))." -Level "WARN"
                }
            }
            else {
                $procdumpStatus = "FAILED_NO_OUTPUT (exit=$($pdProc.ExitCode))"
                Write-TriageLog -Message "ProcDump finished without output file (exit=$($pdProc.ExitCode))." -Level "WARN"
            }
        }
        catch {
            $procdumpStatus = "ERROR: $($_.Exception.Message)"
            Write-TriageLog -Message "ProcDump execution error for PID ${targetPid}: $($_.Exception.Message)" -Level "ERROR"
        }
    }
}

$processCount = 0
try {
    $procs = Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
        Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate
    $processCount = @($procs).Count
    $procs | Export-Csv -LiteralPath (Join-Path $caseDir "processes.csv") -NoTypeInformation -Encoding UTF8
    Write-TriageLog -Message "Collected $processCount running processes."
}
catch {
    $msg = "Failed to collect processes: $($_.Exception.Message)"
    $warnings.Add($msg)
    Write-TriageLog -Message $msg -Level "WARN"
}

$tcpCount = 0
try {
    $tcpConns = Get-NetTCPConnection -ErrorAction Stop |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime
    $tcpCount = @($tcpConns).Count
    $tcpConns | Export-Csv -LiteralPath (Join-Path $caseDir "network_connections.csv") -NoTypeInformation -Encoding UTF8
    Write-TriageLog -Message "Collected $tcpCount TCP connections."
}
catch {
    $msg = "Get-NetTCPConnection failed, falling back to netstat: $($_.Exception.Message)"
    $warnings.Add($msg)
    Write-TriageLog -Message $msg -Level "WARN"
    try {
        $netstatOut = & netstat.exe -ano 2>&1
        Set-Content -LiteralPath (Join-Path $caseDir "network_connections_netstat.txt") -Value $netstatOut -Encoding UTF8
    }
    catch {
        Write-TriageLog -Message "netstat fallback failed: $($_.Exception.Message)" -Level "WARN"
    }
}

try {
    Export-RegistryRunKeys -OutputPath (Join-Path $caseDir "registry_run_keys.txt")
    Write-TriageLog -Message "Collected Registry Run/RunOnce keys."
}
catch {
    $msg = "Failed to collect Registry Run keys: $($_.Exception.Message)"
    $warnings.Add($msg)
    Write-TriageLog -Message $msg -Level "WARN"
}

$prefetchCopied = 0
try {
    $prefetchSrc = "C:\Windows\Prefetch"
    if (Test-Path -LiteralPath $prefetchSrc) {
        $pfItems = Get-ChildItem -LiteralPath $prefetchSrc -Filter "*.pf" -File -ErrorAction Stop |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First $MaxPrefetchFiles

        $pfItems | Select-Object Name, Length, CreationTime, LastWriteTime |
            Export-Csv -LiteralPath (Join-Path $caseDir "prefetch_list.csv") -NoTypeInformation -Encoding UTF8

        $pfDestDir = Join-Path $caseDir "prefetch"
        New-Item -ItemType Directory -Path $pfDestDir -Force | Out-Null
        foreach ($pf in $pfItems) {
            try {
                Copy-Item -LiteralPath $pf.FullName -Destination (Join-Path $pfDestDir $pf.Name) -Force -ErrorAction Stop
                $prefetchCopied++
            }
            catch {
                Write-TriageLog -Message "Failed copying Prefetch file $($pf.Name): $($_.Exception.Message)" -Level "WARN"
            }
        }
        Write-TriageLog -Message "Copied $prefetchCopied Prefetch files."
    }
    else {
        $warnings.Add("Prefetch directory not found at $prefetchSrc")
        Write-TriageLog -Message "Prefetch directory not found at $prefetchSrc" -Level "WARN"
    }
}
catch {
    $msg = "Failed to collect Prefetch artifacts: $($_.Exception.Message)"
    $warnings.Add($msg)
    Write-TriageLog -Message $msg -Level "WARN"
}

$summaryLines = @(
    "AutoDFIR Live Triage Summary",
    "===========================",
    "Case ID          : $caseName",
    "Timestamp (Local): $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'))",
    "Timestamp (UTC)  : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))",
    "Hostname         : $hostname",
    "Agent Name       : $agentName",
    "SOC Server IP    : $SocServerIp",
    "Rule ID          : $ruleId",
    "Rule Description : $ruleDesc",
    "Target PID       : $targetPidStr",
    "Target Image     : $targetImage",
    "Target CmdLine   : $targetCmdLine",
    "Containment      : $containmentStatus",
    "ProcDump Status  : $procdumpStatus",
    "Process Count    : $processCount",
    "TCP Conn Count   : $tcpCount",
    "Prefetch Copied  : $prefetchCopied",
    "Warnings         : $(if ($warnings.Count -eq 0) { 'None' } else { ($warnings -join '; ') })"
)

try {
    Set-Content -LiteralPath (Join-Path $caseDir "triage_summary.txt") -Value $summaryLines -Encoding UTF8
}
catch {
    Write-TriageLog -Message "Failed writing triage_summary.txt: $($_.Exception.Message)" -Level "WARN"
}

$zipPath = Join-Path $StagingRoot "${caseName}.zip"
try {
    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $caseDir,
        $zipPath,
        [System.IO.Compression.CompressionLevel]::Fastest,
        $false
    )
    Write-TriageLog -Message "Created evidence archive: $zipPath"
}
catch {
    Write-TriageLog -Message "Failed creating ZIP archive ${zipPath}: $($_.Exception.Message)" -Level "ERROR"
    exit 1
}

try {
    $sha256 = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    Write-TriageLog -Message "Computed SHA-256 for ${zipPath}: $sha256"
}
catch {
    Write-TriageLog -Message "Failed computing SHA-256 for ${zipPath}: $($_.Exception.Message)" -Level "ERROR"
    exit 1
}

$uploadOk = Send-EvidencePackage `
    -UploadUrl $DfirUploadUrl `
    -ZipPath $zipPath `
    -Sha256 $sha256 `
    -Hostname $hostname `
    -RuleId $ruleId `
    -TargetPid $targetPidStr `
    -MaxRetries $MaxUploadRetries

if (-not $uploadOk) {
    Write-TriageLog -Message "All $MaxUploadRetries upload attempts to $DfirUploadUrl failed. Archive preserved at $zipPath" -Level "ERROR"
    exit 1
}

Write-TriageLog -Message "AutoDFIR triage completed successfully for $caseName."
exit 0
