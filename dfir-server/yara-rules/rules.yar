rule AutoDFIR_PowerShell_Obfuscation_Memory
{
    meta:
        description = "Detects PowerShell reverse shell, download cradle, or AMSI bypass payload syntax in memory dumps"
        mitre_attack = "T1059.001"
        severity = "high"

    strings:
        $rs1 = "New-Object System.Net.Sockets.TCPClient(" nocase ascii wide
        $rs2 = "New-Object Net.Sockets.TCPClient(" nocase ascii wide
        $rs3 = ".GetStream()" nocase ascii wide
        $rs4 = "iex $data" nocase ascii wide
        $rs5 = "2>&1 | Out-String" nocase ascii wide

        $dc1 = "New-Object Net.WebClient" nocase ascii wide
        $dc2 = "New-Object System.Net.WebClient" nocase ascii wide
        $dc3 = ".DownloadString(" nocase ascii wide
        $dc4 = ".DownloadData(" nocase ascii wide
        $dc5 = "IEX (" nocase ascii wide
        $dc6 = "IEX(" nocase ascii wide

        $ab1 = "amsiInitFailed" nocase ascii wide
        $ab2 = "NonPublic,Static" nocase ascii wide

    condition:
        (($rs1 or $rs2) and ($rs3 or $rs4 or $rs5)) or
        (($dc1 or $dc2) and ($dc3 or $dc4)) or
        (($dc3 or $dc4) and ($dc5 or $dc6)) or
        ($ab1 and $ab2)
}

rule AutoDFIR_LOLBin_Staging_Memory
{
    meta:
        description = "Detects LOLBin staging paired with persistence or download command syntax in memory dumps"
        mitre_attack = "T1105"
        severity = "high"

    strings:
        $l1 = "certutil" nocase ascii wide
        $l2 = "-urlcache" nocase ascii wide
        $l3 = "bitsadmin" nocase ascii wide
        $l4 = "/transfer" nocase ascii wide
        $l5 = "Invoke-WebRequest -Uri" nocase ascii wide
        $l6 = "Start-BitsTransfer -Source" nocase ascii wide
        $l7 = ".DownloadFile(" nocase ascii wide
        $l8 = "REG ADD" nocase ascii wide
        $l9 = "CurrentVersion\\Run" nocase ascii wide
        $l10 = "schtasks /create" nocase ascii wide

    condition:
        ($l1 and $l2) or
        ($l3 and $l4) or
        ($l8 and $l9) or
        ($l5 and ($l7 or $l9 or $l10)) or
        ($l6 and ($l9 or $l10)) or
        ($l7 and ($l9 or $l10))
}

rule AutoDFIR_Credential_Discovery_Memory
{
    meta:
        description = "Detects credential dumping or LSASS/SAM harvesting indicators in process memory dumps"
        mitre_attack = "T1003"
        severity = "critical"

    strings:
        $m1 = "sekurlsa::" nocase ascii wide
        $m2 = "Invoke-Mimikatz" nocase ascii wide
        $m3 = "comsvcs.dll, MiniDump" nocase ascii wide
        $m4 = "reg save hklm\\sam" nocase ascii wide
        $m5 = "reg save hklm\\system" nocase ascii wide
        $n1 = "ntds.dit" nocase ascii wide
        $n2 = "vssadmin" nocase ascii wide
        $n3 = "esentutl" nocase ascii wide

    condition:
        any of ($m*) or ($n1 and ($n2 or $n3))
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
