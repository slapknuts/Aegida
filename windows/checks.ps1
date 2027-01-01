# Aegida's read-only checks. The Aegida service runs this file as it is; open it to see exactly what is looked at.
# Nothing here changes a setting. Output: one JSON object, {"check": {"ok": true, "data": [...]}, ...}.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$result = [ordered]@{}

function Check([string]$Name, [scriptblock]$Body) {
    try { $result[$Name] = @{ ok = $true; data = @(& $Body) } }
    catch { $result[$Name] = @{ ok = $false; error = [string]$_.Exception.Message } }
}
$isClient = $true
try { $isClient = (Get-CimInstance Win32_OperatingSystem).ProductType -eq 1 } catch { }

# Antivirus and firewall programs Windows knows about
Check 'antivirus' {
    if ($isClient) {
        Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
            ForEach-Object { @{ Name = [string]$_.displayName; State = [int64]$_.productState } }
    }
}
Check 'firewall_products' {
    if ($isClient) {
        Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct |
            ForEach-Object { @{ Name = [string]$_.displayName; State = [int64]$_.productState } }
    }
}
Check 'firewall' {
    Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { [string]$_.Enabled -eq 'False' } | ForEach-Object { [string]$_.Name }
}
Check 'defender' {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        # fails when another antivirus has replaced Defender: then there is nothing to report
        try { $s = Get-MpComputerStatus } catch { $s = $null }
        if ($s) {
            @{ RealTime = [bool]$s.RealTimeProtectionEnabled; Tamper = [bool]$s.IsTamperProtected
               Mode = [string]$s.AMRunningMode; SignatureAge = [int][Math]::Min([int64]$s.AntivirusSignatureAge, 9999) }
        }
    }
}
Check 'defender_exclusions' {
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
        try { $p = Get-MpPreference } catch { $p = $null }
        if ($p) {
            foreach ($x in $p.ExclusionPath) { if ($x) { "folder or file: $x" } }
            foreach ($x in $p.ExclusionExtension) { if ($x) { "file type: $x" } }
            foreach ($x in $p.ExclusionProcess) { if ($x) { "program: $x" } }
        }
    }
}
# Names of threats Defender found in the last 30 days (not the files' names)
Check 'defender_history' {
    if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
        try { $hits = @(Get-MpThreatDetection); $known = @(Get-MpThreat) } catch { $hits = @(); $known = @() }
        $recent = $hits | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-30) }
        foreach ($g in ($recent | Group-Object ThreatID)) {
            $t = $known | Where-Object { [string]$_.ThreatID -eq $g.Name } | Select-Object -First 1
            if ($t) {
                $when = ($g.Group | Sort-Object InitialDetectionTime | Select-Object -Last 1).InitialDetectionTime
                @{ Name = [string]$t.ThreatName; Active = [bool]$t.IsActive; When = $when.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
            }
        }
    }
}
# Date of the newest installed Windows update
Check 'updates' {
    $d = Get-HotFix | ForEach-Object { try { $_.InstalledOn } catch { } } | Where-Object { $_ } | Sort-Object | Select-Object -Last 1
    if ($d) { ([datetime]$d).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
}
Check 'encryption' {
    $v = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume |
        Where-Object { $_.DriveLetter -eq $env:SystemDrive } | Select-Object -First 1
    if ($v) { [bool]($v.ProtectionStatus -eq 1) }
}
Check 'smb1' { [bool](Get-SmbServerConfiguration).EnableSMB1Protocol }
Check 'guest' {
    $g = Get-LocalUser | Where-Object { [string]$_.SID -match '-501$' } | Select-Object -First 1
    if ($g) { [bool]$g.Enabled }
}
Check 'administrators' {
    try { Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { [string]$_.Name } }
    catch {
        # that command fails if a deleted account is still listed in the group; ask the older interface
        $name = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        $group = [ADSI]"WinNT://./$name,group"
        foreach ($m in @($group.Invoke('Members'))) { [string]$m.GetType().InvokeMember('Name', 'GetProperty', $null, $m, $null) }
    }
}
# Scheduled tasks that didn't come with Windows
Check 'scheduled_tasks' {
    foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and [string]$_.State -ne 'Disabled' })) {
        foreach ($a in $t.Actions) {
            if ($a.PSObject.Properties['Execute'] -and $a.Execute) {
                @{ Name = [string]($t.TaskPath + $t.TaskName); Command = (([string]$a.Execute) + ' ' + ([string]$a.Arguments)).Trim(); User = [string]$t.Principal.UserId }
            }
        }
    }
}
# Commands hidden in Windows' event system, a favourite of malware that leaves no files
Check 'wmi_consumers' {
    foreach ($c in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        Get-CimInstance -Namespace root/subscription -ClassName $c | ForEach-Object {
            $text = [string]$_.CommandLineTemplate + [string]$_.ScriptText
            [string]$_.Name + ': ' + $text.Substring(0, [Math]::Min(500, $text.Length))
        }
    }
}
# Programs accepting connections from the network on a few risky ports
Check 'listeners' {
    $ports = 21, 22, 23, 1337, 4444, 5800, 5900, 5901, 31337
    $open = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $ports -contains $_.LocalPort -and $_.LocalAddress -notlike '127.*' -and $_.LocalAddress -ne '::1' }
    foreach ($g in ($open | Group-Object LocalPort)) {
        $p = Get-Process -Id $g.Group[0].OwningProcess -ErrorAction SilentlyContinue
        @{ Port = [int]$g.Name; Process = [string]$p.ProcessName }
    }
}
# Trusted root certificates whose secret key is on this computer: whoever has the key can read encrypted web traffic
Check 'root_certificates' {
    Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.HasPrivateKey -and $_.Subject -notmatch 'CN=localhost' } |
        ForEach-Object { [string]$_.Subject }
}
# How many sign-ins failed in the last day (a count only)
Check 'failed_sign_ins' {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddDays(-1) } -MaxEvents 5000 -ErrorAction SilentlyContinue).Count
}
$result | ConvertTo-Json -Depth 5 -Compress
