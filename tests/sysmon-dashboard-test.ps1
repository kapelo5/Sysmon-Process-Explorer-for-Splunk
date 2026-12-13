<#
Harmless activity generator to check the Sysmon processes / process graph dashboards end to end.
Run as a normal user (no admin needed) on a Windows host that sends Sysmon to Splunk:
    powershell -ExecutionPolicy Bypass -File .\sysmon-dashboard-test.ps1            # safe default set
    powershell -ExecutionPolicy Bypass -File .\sysmon-dashboard-test.ps1 -RunKey     # + Run key write/delete
    powershell -ExecutionPolicy Bypass -File .\sysmon-dashboard-test.ps1 -Injection  # + benign remote thread
Nothing is downloaded or executed from the internet, nothing is left behind. Every command line carries the
marker "sysmon-dash-test" so it is easy to find. Whether each event shows up depends on the host's Sysmon config.
-RunKey and -Injection look like persistence / injection to an EDR (Defender, MDE): use them only where
an alert is expected or fine.
#>
param([switch]$RunKey, [switch]$Injection)
$ErrorActionPreference = 'Stop'
$m = 'sysmon-dash-test'
$start = Get-Date
$log = @()
function Step($tab, $what) { $script:log += [pscustomobject]@{ Tab = $tab; Done = $what }; Write-Host "[$tab] $what" }

# Processes + LOL* (LOLBAS): powershell -> cmd -> whoami / hostname / certutil -? (help text only)
cmd.exe /c "rem $m & whoami >nul & hostname >nul & certutil.exe -? >nul"
Step 'Processes / LOL*' 'cmd.exe -> whoami, hostname, certutil -? (certutil is in LOLBAS)'

# Network + LOL* (LOLRMM, LOLFSaaS): DNS lookups only, plus one HTTPS GET to example.com
foreach ($d in 'example.com', 'anydesk.com', 'pastebin.com') {
    try { Resolve-DnsName $d -Type A -ErrorAction Stop | Out-Null; Step 'Network' "DNS $d" } catch { Step 'Network' "DNS $d FAILED: $_" }
}
try { Invoke-WebRequest "https://example.com/?$m" -UseBasicParsing -TimeoutSec 10 | Out-Null; Step 'Network' 'HTTPS GET example.com' }
catch { Step 'Network' "HTTPS example.com FAILED: $_" }

# Files: create a .bat and a .txt in %TEMP% (never run), then delete them
$dir = Join-Path $env:TEMP $m
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Set-Content -Path (Join-Path $dir "$m.bat") -Value "rem $m (never executed)"
Set-Content -Path (Join-Path $dir "$m.txt") -Value $m
Start-Sleep -Seconds 2
Remove-Item -Recurse -Force $dir
Step 'Files' "created + deleted $dir\$m.bat and .txt"

# DLLs: load a signed Windows DLL into this PowerShell (only logged if the config logs image loads)
Add-Type -AssemblyName System.Windows.Forms
Step 'DLLs' 'loaded System.Windows.Forms (signed .NET DLL)'

# Registry: harmless key under HKCU\Software, then removed
$k = "HKCU:\Software\$m"
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name marker -Value $m
Remove-Item -Path $k -Recurse -Force
Step 'Registry' "created + deleted $k"
if ($RunKey) {
    $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    Set-ItemProperty -Path $run -Name $m -Value "cmd.exe /c rem $m"
    Start-Sleep -Seconds 2
    Remove-ItemProperty -Path $run -Name $m
    Step 'Registry' "Run value $m set + removed (points to a no-op 'cmd /c rem')"
}

# Injection: start ping.exe as a target, create a thread in it that starts at ExitThread (exits at once,
# no memory is written or read), then stop ping. Sysmon logs EventID 8 (+10 for the OpenProcess).
if ($Injection) {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class SdtNative {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi)] public static extern IntPtr GetModuleHandle(string name);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi)] public static extern IntPtr GetProcAddress(IntPtr mod, string name);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr CreateRemoteThread(IntPtr proc, IntPtr attr, uint stack, IntPtr start, IntPtr param, uint flags, IntPtr id);
    [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
}
'@
    $p = Start-Process ping.exe -ArgumentList '-n 30 127.0.0.1' -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 1
    $h = [SdtNative]::OpenProcess(0x0002 -bor 0x0400, $false, $p.Id)   # CREATE_THREAD | QUERY_INFORMATION
    $exit = [SdtNative]::GetProcAddress([SdtNative]::GetModuleHandle('kernel32.dll'), 'ExitThread')  # same address in every process this boot
    $t = [SdtNative]::CreateRemoteThread($h, [IntPtr]::Zero, 0, $exit, [IntPtr]::Zero, 0, [IntPtr]::Zero)
    if ($t -ne [IntPtr]::Zero) { [SdtNative]::WaitForSingleObject($t, 5000) | Out-Null; [SdtNative]::CloseHandle($t) | Out-Null }
    [SdtNative]::CloseHandle($h) | Out-Null
    Stop-Process -Id $p.Id -Force
    Step 'Injection' "remote thread into ping.exe (PID $($p.Id)) at ExitThread, ping stopped"
}

Write-Host ''
Write-Host "Host: $env:COMPUTERNAME   PowerShell PID: $PID   Started: $($start.ToString('yyyy-MM-dd HH:mm:ss'))"
Write-Host "In Sysmon processes: Host = $env:COMPUTERNAME, Processes tab filter = $m, click the PID of the cmd.exe row's parent ($PID)."
$log | Format-Table -AutoSize
