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
