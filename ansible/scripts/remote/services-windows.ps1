# Läuft auf dem Windows-Server (ansible.windows.win_powershell): ermittelt, was gerade läuft.
# Ändert nichts. Ausgabe wie services-linux.py. __STABLE__ = Abstand der zweiten Messung (0 = nur eine).
$Ansible.Changed = $false
$stable = __STABLE__
function Get-Running {
    $res = @()
    # Nur Dienste mit Starttyp Automatisch. Trigger-Dienste und Dienste je Benutzer kommen und gehen von selbst.
    foreach ($s in (Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State='Running'")) {
        if ($s.Name -match '^(gupdate|edgeupdate|sppsvc|RemoteRegistry|MapsBroker|CDPSvc|tiledatamodelsvc|WbioSrvc|clr_optimization.*|GoogleUpdater.*|TrustedInstaller|BITS|wuauserv|UsoSvc|DoSvc|InstallService)') { continue }
        if ($s.Name -match '_[0-9a-f]{4,}$') { continue }
        if (Test-Path ("HKLM:\SYSTEM\CurrentControlSet\Services\" + $s.Name + "\TriggerInfo")) { continue }
        $res += "Dienst " + $s.Name
    }
    # Ab 49152 vergibt Windows Ports zufällig
    foreach ($p in (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -lt 49152 } | Select-Object -ExpandProperty LocalPort -Unique)) {
        $res += "Port $p/tcp"
    }
    $res | Sort-Object -Unique
}
$run = @(Get-Running)
if ($stable -gt 0) {
    Start-Sleep -Seconds $stable
    $second = @(Get-Running)
    $run = @($run | Where-Object { $second -contains $_ })
}
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('yyyyMMddHHmm')
ConvertTo-Json -Compress @{ running = $run; boot_id = $boot }
