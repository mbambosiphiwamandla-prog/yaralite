/* YaraLite demo rules: suspicious script content.
   Signatures match synthetic samples only; they are teaching examples,
   not production detections. */

rule Suspicious_PowerShell_Downloader
{
    meta:
        description = "PowerShell download-and-execute pattern"
        severity = "high"
        mitre = "T1059.001"
    strings:
        $ps1 = "powershell" nocase
        $enc = "-enc" nocase
        $dl1 = "downloadstring" nocase
        $dl2 = "invoke-webrequest" nocase
        $iex = "invoke-expression" nocase
    condition:
        $ps1 and 2 of ($enc, $dl1, $dl2, $iex)
}

rule PHP_Webshell_Indicators
{
    meta:
        description = "Possible PHP webshell (eval/exec of request input)"
        severity = "high"
        mitre = "T1505.003"
    strings:
        $php = "<?php"
        $e1 = "eval(" nocase
        $e2 = "shell_exec" nocase
        $e3 = "passthru" nocase
        $e4 = "base64_decode" nocase
        $req1 = "$_GET" nocase
        $req2 = "$_POST" nocase
    condition:
        $php and 2 of ($e*) and any of ($req*)
}

rule Windows_Registry_Persistence
{
    meta:
        description = "Script adding a Run-key or scheduled-task persistence entry"
        severity = "medium"
        mitre = "T1060"
    strings:
        $reg = "reg add" nocase fullword
        $run = "CurrentVersion\\Run" nocase
        $task = "schtasks" nocase fullword
        $create = "/create" nocase
    condition:
        ($reg and $run) or ($task and $create)
}

rule Ransom_Note_Indicators
{
    meta:
        description = "Text resembling a ransomware note"
        severity = "high"
        mitre = "T1486"
    strings:
        $r1 = "your files are encrypted" nocase
        $r2 = "your files have been encrypted" nocase
        $r3 = "bitcoin" nocase fullword
        $r4 = "decrypt your files" nocase
        $r5 = "payment" nocase fullword
    condition:
        any of ($r1, $r2) and 2 of ($r3, $r4, $r5)
}

rule Long_Base64_Blob
{
    meta:
        description = "Long base64-looking blob (possible embedded payload)"
        severity = "medium"
        mitre = "T1027"
    strings:
        $b64 = /[A-Za-z0-9+\/]{120,}={0,2}/
    condition:
        $b64
}
