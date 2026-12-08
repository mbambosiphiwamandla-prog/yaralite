/* YaraLite demo rules: industry test file and executable headers.
   All synthetic / safe-by-design; the EICAR string is stored as hex so
   this file itself does not contain the literal test string. */

rule EICAR_Test_File
{
    meta:
        description = "EICAR standard anti-malware test file (harmless by design)"
        severity = "low"
        mitre = ""
    strings:
        // "X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E
                   29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41
                   52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49
                   4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar
}

rule Windows_PE_Executable
{
    meta:
        description = "Windows PE executable (MZ header at offset 0)"
        severity = "info"
        mitre = ""
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule Linux_ELF_Binary
{
    meta:
        description = "Linux ELF binary (magic bytes at offset 0)"
        severity = "info"
        mitre = ""
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        $elf at 0
}
