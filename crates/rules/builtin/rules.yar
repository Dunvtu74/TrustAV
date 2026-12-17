/*
    TrustAV built-in rules
    Each rule carries a confidence (1..5). Only rules with confidence >= 4 can
    produce an automatic quarantine; confidence 3 and below are advisory.
    Keep every high-confidence rule narrow and document false-positive risks.
*/

rule TrustAV_SelfTest_Marker
{
    meta:
        confidence = 5
        family = "TrustAV.SelfTest"
        description = "Безвредный тестовый маркер TrustAV (проверка защиты)"
        reference = "TrustAV QA"
    strings:
        $m = "TRUSTAV-SELFTEST-7f3c1a9e-4b2d-4f80-9c1e-6a5d2b8f0c11" ascii
    condition:
        filesize < 1MB and $m
}

rule TrustAV_PS_Download_Exec
{
    meta:
        confidence = 4
        family = "PowerShell.DownloadExec"
        description = "Скрипт скачивает и запускает код в скрытом или закодированном режиме"
        reference = "MITRE ATT&CK T1059.001, T1105"
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "DownloadData" ascii wide nocase
        $dl4 = "Invoke-WebRequest" ascii wide nocase
        $dl5 = "Invoke-RestMethod" ascii wide nocase
        $dl6 = "Net.WebClient" ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = "IEX" ascii wide nocase
        $st1 = "-EncodedCommand" ascii wide nocase
        $st2 = "FromBase64String" ascii wide nocase
        $st3 = "-WindowStyle Hidden" ascii wide nocase
        $st4 = "-w hidden" ascii wide nocase
        $st5 = "ExecutionPolicy Bypass" ascii wide nocase
        $st6 = "-nop" ascii wide nocase
        $ps1 = "powershell" ascii wide nocase
        $ps2 = "pwsh" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 512KB and ($dl1 or $dl2 or $dl3 or $dl4 or $dl5 or $dl6) and ($ex1 or $ex2) and ($st1 or $st2 or $st3 or $st4 or $st5 or $st6) and ($ps1 or $ps2 or $st1 or $st2)
}

rule TrustAV_PS_AMSI_Bypass
{
    meta:
        confidence = 4
        family = "PowerShell.AMSIBypass"
        description = "Попытка отключить антивирусную проверку AMSI из сценария"
        reference = "MITRE ATT&CK T1562.001"
    strings:
        $a = "amsiInitFailed" ascii wide nocase
        $b1 = "AmsiScanBuffer" ascii wide
        $b2 = "AmsiUtils" ascii wide
        $c1 = "GetType" ascii wide nocase
        $c2 = "SetValue" ascii wide nocase
        $c3 = "VirtualProtect" ascii wide nocase
        $c4 = "Reflection" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 2MB and ($a or ($b1 and ($c3 or $c1 or $c2)) or ($b2 and ($c1 or $c4)))
}

rule TrustAV_PS_Encoded_Launch
{
    meta:
        confidence = 3
        family = "PowerShell.EncodedCommand"
        description = "Запуск PowerShell с закодированной командой"
        reference = "MITRE ATT&CK T1059.001"
    strings:
        // A real encoded PowerShell launch: interpreter, flag and a long
        // base64-like argument within 80 characters. Matching the bare
        // substrings "powershell" and "-enc" anywhere in a file produced
        // false positives on editor mode definitions and MIME type tables
        // containing strings like "application/pgp-encrypted".
        $cmd = /(powershell|pwsh)(\.exe)?[^\r\n]{1,80}-(enc|encodedcommand|e)[ \t]+[A-Za-z0-9+\/=]{16,}/ nocase ascii
    condition:
        uint16(0) != 0x5A4D and filesize < 1MB and $cmd
}

rule TrustAV_Script_Download_Exec
{
    meta:
        confidence = 3
        family = "Script.DownloadExec"
        description = "Сценарий сочетает загрузку из сети с запуском команд"
        reference = "MITRE ATT&CK T1059, T1105"
    strings:
        $dl1 = "MSXML2.XMLHTTP" ascii wide nocase
        $dl2 = "WinHttp.WinHttpRequest" ascii wide nocase
        $dl3 = "URLDownloadToFile" ascii wide nocase
        $dl4 = "certutil -urlcache" ascii wide nocase
        $dl5 = "bitsadmin /transfer" ascii wide nocase
        $dl6 = "Invoke-WebRequest" ascii wide nocase
        $ex1 = "WScript.Shell" ascii wide nocase
        $ex2 = "Shell.Application" ascii wide nocase
        $ex3 = "ShellExecute" ascii wide nocase
        $ex4 = "Start-Process" ascii wide nocase
        $ex5 = "rundll32" ascii wide nocase
        $ex6 = "mshta" ascii wide nocase
        $h1 = "-w hidden" ascii wide nocase
        $h2 = "WindowStyle Hidden" ascii wide nocase
        $h3 = "FromBase64String" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 1MB and ($dl1 or $dl2 or $dl3 or $dl4 or $dl5 or $dl6) and ($ex1 or $ex2 or $ex3 or $ex4 or $ex5 or $ex6) and ($h1 or $h2 or $h3)
}

rule TrustAV_ShadowCopy_Deletion
{
    meta:
        confidence = 4
        family = "Ransom.ShadowCopyDeletion"
        description = "Команды удаления теневых копий и отключения восстановления — типичное поведение шифровальщика"
        reference = "MITRE ATT&CK T1490"
    strings:
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "vssadmin.exe delete shadows" ascii wide nocase
        $wmic = "wmic shadowcopy delete" ascii wide nocase
        $quiet = "/quiet" ascii wide nocase
        $all = "/all" ascii wide nocase
        $rec1 = "recoveryenabled no" ascii wide nocase
        $rec2 = "ignoreallfailures" ascii wide nocase
        $wb = "wbadmin delete catalog" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 2MB and ((($vss1 or $vss2 or $wmic) and ($all or $quiet)) or ($wb and ($quiet or $rec1)) or (($vss1 or $vss2) and ($rec1 or $rec2)))
}

rule TrustAV_Browser_Credential_Stealer
{
    meta:
        confidence = 4
        family = "Infostealer.BrowserCredentials"
        description = "Запрос к базе паролей браузера в сочетании с отправкой данных в мессенджер или вебхук"
        reference = "MITRE ATT&CK T1555.003"
    strings:
        $q = "SELECT origin_url, username_value, password_value" ascii wide nocase
        $db = "Login Data" ascii wide
        $state = "Local State" ascii wide
        $exfil1 = "discord.com/api/webhooks" ascii wide nocase
        $exfil2 = "api.telegram.org" ascii wide nocase
        $exfil3 = "webhook" ascii wide nocase
    condition:
        filesize < 10MB and $q and $db and ($state or $exfil1 or $exfil2 or $exfil3) and ($exfil1 or $exfil2 or $exfil3)
}

rule TrustAV_Mimikatz_Commands
{
    meta:
        confidence = 5
        family = "CredentialTool.Mimikatz"
        description = "Команды Mimikatz для извлечения паролей и хешей"
        reference = "MITRE ATT&CK T1003"
    strings:
        $m = "mimikatz" ascii wide nocase
        $c1 = "sekurlsa::logonpasswords" ascii wide nocase
        $c2 = "lsadump::sam" ascii wide nocase
        $c3 = "lsadump::dcsync" ascii wide nocase
        $c4 = "privilege::debug" ascii wide nocase
        $c5 = "kerberos::golden" ascii wide nocase
    condition:
        filesize < 20MB and (($c1 and ($c2 or $c3 or $c4)) or ($m and ($c1 or $c2 or $c3 or $c5)))
}

rule TrustAV_LNK_Stealth_Command
{
    meta:
        confidence = 3
        family = "LNK.SuspiciousCommand"
        description = "Ярлык запускает скрытую или закодированную команду"
        reference = "MITRE ATT&CK T1204.002"
    strings:
        $ps = "powershell" ascii wide nocase
        $pw = "pwsh" ascii wide nocase
        $enc = "-enc" ascii wide nocase
        $hidden = "-w hidden" ascii wide nocase
        $winhidden = "WindowStyle Hidden" ascii wide nocase
        $dl = "DownloadString" ascii wide nocase
        $hta = "mshta" ascii wide nocase
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and filesize < 256KB and (($ps or $pw) and ($enc or $hidden or $winhidden) and ($dl or $http or $https or $hta))
}

rule TrustAV_Defender_Tamper
{
    meta:
        confidence = 3
        family = "DefenseEvasion.DisableDefender"
        description = "Команда отключения защиты Microsoft Defender или добавления исключений"
        reference = "MITRE ATT&CK T1562.001"
    strings:
        $s1 = "Set-MpPreference" ascii wide nocase
        $s2 = "Add-MpPreference" ascii wide nocase
        $a1 = "DisableRealtimeMonitoring" ascii wide nocase
        $a2 = "DisableIOAVProtection" ascii wide nocase
        $a3 = "DisableBehaviorMonitoring" ascii wide nocase
        $a4 = "ExclusionPath" ascii wide nocase
        $a5 = "ExclusionProcess" ascii wide nocase
        $n1 = "netsh advfirewall set" ascii wide nocase
        $n2 = "state off" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 1MB and (($s1 and ($a1 or $a2 or $a3)) or ($s2 and ($a4 or $a5)) or ($n1 and $n2))
}

rule TrustAV_CoinMiner_Indicators
{
    meta:
        confidence = 3
        family = "CoinMiner"
        description = "Признаки встроенного майнера криптовалют"
        reference = "MITRE ATT&CK T1496"
    strings:
        $p1 = "stratum+tcp://" ascii wide nocase
        $p2 = "stratum+ssl://" ascii wide nocase
        $p3 = "stratum+tcps://" ascii wide nocase
        $m1 = "xmrig" ascii wide nocase
        $m2 = "minerd" ascii wide nocase
        $m3 = "cryptonight" ascii wide nocase
        $w1 = "--donate-level" ascii wide nocase
        $w2 = "-o pool." ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and ($p1 or $p2 or $p3) and ($m1 or $m2 or $m3 or $w1 or $w2)
}
