rule AutoDFIR_PowerShell_Obfuscation_Memory
{
    meta:
        description = "Detects PowerShell obfuscation, AMSI bypass, or download cradle indicators in memory dumps"
        mitre_attack = "T1059.001"
        severity = "high"

    strings:
        $s1 = "FromBase64String" nocase ascii wide
        $s2 = "DownloadString" nocase ascii wide
        $s3 = "Invoke-Expression" nocase ascii wide
        $s4 = "Net.WebClient" nocase ascii wide
        $s5 = "EncodedCommand" nocase ascii wide
        $s6 = "AmsiUtils" nocase ascii wide
        $s7 = "amsiInitFailed" nocase ascii wide
        $s8 = "Reflection.Assembly" nocase ascii wide

    condition:
        2 of them
}

rule AutoDFIR_LOLBin_Staging_Memory
{
    meta:
        description = "Detects LOLBin staging, HTTP download, or persistence strings in process memory dumps"
        mitre_attack = "T1105"
        severity = "high"

    strings:
        $s1 = "Invoke-WebRequest" nocase ascii wide
        $s2 = "Start-BitsTransfer" nocase ascii wide
        $s3 = "-urlcache" nocase ascii wide
        $s4 = "bitsadmin" nocase ascii wide
        $s5 = "CurrentVersion\\Run" nocase ascii wide
        $s6 = "schtasks /create" nocase ascii wide
        $s7 = "DownloadFile" nocase ascii wide

    condition:
        2 of them
}

rule AutoDFIR_Credential_Discovery_Memory
{
    meta:
        description = "Detects credential dumping or LSASS/SAM harvesting indicators in process memory dumps"
        mitre_attack = "T1003"
        severity = "critical"

    strings:
        $s1 = "sekurlsa" nocase ascii wide
        $s2 = "lsass.exe" nocase ascii wide
        $s3 = "MiniDumpWriteDump" nocase ascii wide
        $s4 = "comsvcs.dll" nocase ascii wide
        $s5 = "reg save hklm\\sam" nocase ascii wide
        $s6 = "Invoke-Mimikatz" nocase ascii wide
        $s7 = "ntds.dit" nocase ascii wide

    condition:
        2 of them
}

rule AutoDFIR_Smoke_Test_Marker
{
    meta:
        description = "Detects benign AutoDFIR end-to-end memory acquisition smoke test marker"
        severity = "info"

    strings:
        $marker = "AUTODFIR_SMOKE_TEST_MARKER_2026" ascii wide

    condition:
        $marker
}
