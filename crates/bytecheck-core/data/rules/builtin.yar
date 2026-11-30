/*
  ByteCheck built-in YARA rules (original, MIT).

  These are deliberately few and conservative: technique-level rules with low false
  positive rates. Add community rule sets (for example YARA-Forge "core") by dropping
  .yar files into %LOCALAPPDATA%\ByteCheck\rules\.

  Every literal is written as a regex with a one-character class (e.g. p[o]wershell)
  so the rule text embedded in ByteCheck's own binaries can never match these rules.

  Metadata ByteCheck understands:
    description  shown as evidence
    severity     info | low | medium | high | critical
    category     threat | suspicious
*/

rule ByteCheck_Test_Marker
{
    meta:
        description = "Harmless ByteCheck test marker"
        severity = "medium"
        category = "threat"
    strings:
        $m = /BYTECHECK-TEST-[M]ARKER-7F3A9C/
    condition:
        $m
}

rule PowerShell_Hidden_Download_Cradle
{
    meta:
        description = "Small script that starts PowerShell hidden or with an encoded command and then downloads or evaluates remote code"
        severity = "high"
        category = "suspicious"
    strings:
        $ps  = /p[o]wershell/ nocase ascii wide
        $h1  = /-w(indowstyle)? +h[i]dden/ nocase ascii wide
        $h2  = /-e(nc|ncodedcommand)? +[A-Za-z0-9+\/=]{40}/ nocase ascii wide
        $h3  = /-n[o]p(rofile)? .{0,40}-e[n]c/ nocase ascii wide
        $d1  = /D[o]wnloadString/ nocase ascii wide
        $d2  = /D[o]wnloadFile/ nocase ascii wide
        $d3  = /Invoke-W[e]bRequest/ nocase ascii wide
        $d4  = /Net\.W[e]bClient/ nocase ascii wide
        $d5  = /Start-B[i]tsTransfer/ nocase ascii wide
        $x1  = /\bI[E]X\b/ ascii wide
        $x2  = /Invoke-Expr[e]ssion/ nocase ascii wide
        $x3  = /FromB[a]se64String/ nocase ascii wide
    condition:
        filesize < 256KB and $ps and any of ($h*) and (any of ($d*) or any of ($x*))
}

rule WSH_Downloader
{
    meta:
        description = "Windows Script Host script that downloads a file, writes it to disk and runs it"
        severity = "high"
        category = "suspicious"
    strings:
        $sh1 = /WScript\.Sh[e]ll/ nocase ascii wide
        $sh2 = /Shell\.Appl[i]cation/ nocase ascii wide
        $run1 = /\.R[u]n\b/ nocase ascii wide
        $run2 = /ShellExec[u]te/ nocase ascii wide
        $net1 = /MSXML2\.(Server)?XMLH[T]TP/ nocase ascii wide
        $net2 = /WinHttp\.WinHttpR[e]quest/ nocase ascii wide
        $stream = /ADODB\.Str[e]am/ nocase ascii wide
    condition:
        filesize < 512KB and any of ($sh*) and any of ($run*) and any of ($net*) and $stream
}

rule HTA_Command_Launcher
{
    meta:
        description = "HTML application (.hta) that launches commands through a script host or PowerShell"
        severity = "medium"
        category = "suspicious"
    strings:
        $hta = /<hta:appl[i]cation/ nocase ascii wide
        $s1 = /WScript\.Sh[e]ll/ nocase ascii wide
        $s2 = /p[o]wershell/ nocase ascii wide
        $s3 = /cmd(\.exe)? +\/[c]/ nocase ascii wide
    condition:
        filesize < 2MB and $hta and any of ($s*)
}

rule Shortcut_Runs_Hidden_Script
{
    meta:
        description = "Windows shortcut whose command line starts PowerShell, mshta or a script host with hidden, encoded or web arguments"
        severity = "medium"
        category = "suspicious"
    strings:
        $h1 = /p[o]wershell/ nocase ascii wide
        $h2 = /m[s]hta/ nocase ascii wide
        $h3 = /[w]script/ nocase ascii wide
        $h4 = /[c]script/ nocase ascii wide
        $a1 = /-e[n]c/ nocase ascii wide
        $a2 = /h[i]dden/ nocase ascii wide
        $a3 = /htt[p]s?:\/\// nocase ascii wide
        $a4 = /javas[c]ript:/ nocase ascii wide
        $a5 = /FromB[a]se64/ nocase ascii wide
    condition:
        uint32(0) == 0x0000004C and filesize < 64KB and any of ($h*) and any of ($a*)
}

rule Credential_Dumping_Tool
{
    meta:
        description = "Command strings from well-known Windows credential-dumping tools"
        severity = "high"
        category = "threat"
    strings:
        $a = /sek[u]rlsa::logonpasswords/ nocase ascii wide
        $b = /lsa[d]ump::sam/ nocase ascii wide
        $c = /sek[u]rlsa::pth/ nocase ascii wide
        $d = /lsa[d]ump::dcsync/ nocase ascii wide
        $e = /privil[e]ge::debug/ nocase ascii wide
    condition:
        2 of them
}

rule Cryptominer
{
    meta:
        description = "Cryptocurrency miner: stratum mining-pool address together with miner settings"
        severity = "medium"
        category = "suspicious"
    strings:
        $pool1 = /str[a]tum\+(tcp|ssl|tls):\/\// nocase ascii wide
        $o1 = /--don[a]te-level/ ascii wide
        $o2 = /"don[a]te-level"/ ascii
        $o3 = /rand[o]mx/ nocase ascii wide
        $o4 = /crypton[i]ght/ nocase ascii wide
        $o5 = /--c[p]u-priority/ ascii wide
    condition:
        $pool1 and any of ($o*)
}
