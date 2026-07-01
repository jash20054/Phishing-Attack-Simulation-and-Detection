/*
  PhishShield AI – YARA Rules for Phishing Document Detection
  These rules are for authorized security research and awareness training only.
*/

rule PhishingDocument_MacroAutoOpen
{
    meta:
        description = "Detects Office documents with auto-execute macros"
        severity = "high"
        category = "phishing"

    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "AutoExec" nocase
        $auto3 = "Document_Open" nocase
        $auto4 = "Workbook_Open" nocase
        $shell = "Shell(" nocase
        $create = "CreateObject" nocase

    condition:
        any of ($auto*) and any of ($shell, $create)
}

rule PhishingDocument_PowerShellDropper
{
    meta:
        description = "Detects documents attempting to launch PowerShell"
        severity = "critical"
        category = "malware"

    strings:
        $ps1 = "powershell" nocase wide ascii
        $ps2 = "Invoke-Expression" nocase
        $ps3 = "IEX(" nocase
        $ps4 = "-EncodedCommand" nocase
        $ps5 = "-enc " nocase
        $encoded = /[A-Za-z0-9+\/]{50,}={0,2}/

    condition:
        any of ($ps1, $ps2, $ps3, $ps4, $ps5) and $encoded
}

rule PhishingDocument_ObfuscatedScript
{
    meta:
        description = "Detects heavily obfuscated scripts in documents"
        severity = "high"
        category = "phishing"

    strings:
        $chr = "Chr(" nocase
        $hex = /\\x[0-9a-fA-F]{2}/
        $b64 = "Base64" nocase
        $eval = "eval(" nocase
        $concat = /\"[^\"]{1,5}\"\s*&\s*\"[^\"]{1,5}\"/

    condition:
        3 of them
}

rule PhishingDocument_CredentialHarvester
{
    meta:
        description = "Detects credential harvesting form patterns"
        severity = "high"
        category = "phishing"

    strings:
        $pw1 = "password" nocase
        $pw2 = "passwd" nocase
        $uname = "username" nocase
        $input_pw = "type=\"password\"" nocase
        $form = "<form" nocase
        $action = "action=" nocase

    condition:
        ($input_pw and $form and $action) or ($pw1 and $uname and $form)
}

rule SuspiciousHTMLRedirect
{
    meta:
        description = "Detects HTML files with suspicious meta or script redirects"
        severity = "medium"
        category = "phishing"

    strings:
        $meta_refresh = "<meta http-equiv=\"refresh\"" nocase
        $js_redirect1 = "window.location" nocase
        $js_redirect2 = "document.location" nocase
        $js_redirect3 = "location.replace(" nocase
        $suspicious_domain = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/

    condition:
        ($meta_refresh or any of ($js_redirect*)) and $suspicious_domain
}
