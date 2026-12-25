# Chay ben trong Windows Sandbox (moi truong Windows cach ly, dung mot lan).
# Nhan mau tu C:\vao, quan sat hanh vi roi ghi ket qua ra C:\ra\behavior.json.

param(
    [int]$TimeoutSec = 30,
    [switch]$CloseWhenDone
)

if ($env:USERNAME -ne 'WDAGUtilityAccount' -or
    -not (Test-Path -LiteralPath 'C:\vao' -PathType Container) -or
    -not (Test-Path -LiteralPath 'C:\ra' -PathType Container)) {
    throw 'Script nay chi chay trong phien Windows Sandbox cua FCG Shield.'
}

function Get-SampleBehavior {
    $pe = Get-ChildItem -LiteralPath 'C:\vao' -File -ErrorAction Stop | Select-Object -First 1
    if (-not $pe) { throw 'Khong tim thay tep mau trong Windows Sandbox.' }

    $watchDirs = @($env:TEMP, "$env:USERPROFILE\Desktop", "$env:USERPROFILE\Downloads", 'C:\ProgramData')
    $before = @{}
    foreach ($dir in $watchDirs) {
        $before[$dir] = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue |
                         Select-Object -ExpandProperty Name)
    }
    $regKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $beforeReg = Get-ItemProperty $regKey -ErrorAction SilentlyContinue | Out-String

    # Child inherits SEM_FAILCRITICALERRORS so loader errors return an exit code.
    Add-Type -Namespace FCGShield -Name NativeErrorMode -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern uint SetErrorMode(uint mode);
public static async System.Threading.Tasks.Task<string> Capture(System.IO.StreamReader stream) {
    var text = new System.Text.StringBuilder();
    var buffer = new char[1024];
    int count;
    while ((count = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) > 0) {
        if (text.Length < 4096) text.Append(buffer, 0, System.Math.Min(count, 4096 - text.Length));
    }
    return text.ToString();
}
'@ -ErrorAction Stop
    $oldMode = [FCGShield.NativeErrorMode]::SetErrorMode(1)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $pe.FullName
    $start.WorkingDirectory = $pe.DirectoryName
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $p = [System.Diagnostics.Process]::Start($start)
    } finally {
        [void][FCGShield.NativeErrorMode]::SetErrorMode($oldMode)
    }
    $rootId = $p.Id
    $children = @{}
    $conns = @{}
    $warnings = @{}
    $samples = 0
    try {
        $stdout = [FCGShield.NativeErrorMode]::Capture($p.StandardOutput)
        $stderr = [FCGShield.NativeErrorMode]::Capture($p.StandardError)
        while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec -and -not $p.WaitForExit(150)) {
            $samples++
            $owners = @{}
            $owners[$rootId] = $pe.Name
            try {
                foreach ($child in (Get-CimInstance Win32_Process -Filter "ParentProcessId=$rootId" -ErrorAction Stop)) {
                    $id = [int]$child.ProcessId
                    $owners[$id] = $child.Name
                    $children[$id] = @{ name=$child.Name; pid=$id; parent=$rootId }
                }
            } catch { $warnings['process'] = 'Process query failed' }
            $lines = & "$env:SystemRoot\System32\netstat.exe" -ano
            if ($LASTEXITCODE -ne 0) { $warnings['tcp'] = 'TCP query failed' }
            foreach ($line in $lines) {
                if ($line -match '^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$') {
                    $id = [int]$Matches[4]
                    if (!$owners.ContainsKey($id) -or $Matches[2].EndsWith(':0')) { continue }
                    $key = "$id/$($Matches[1])/$($Matches[2])"
                    $conns[$key] = @{ pid=$id; name=$owners[$id]; local=$Matches[1]; remote=$Matches[2]; state=$Matches[3] }
                }
            }
        }
        $timedOut = -not $p.HasExited
        if ($timedOut) {
            Stop-Process -InputObject $p -Force -ErrorAction SilentlyContinue
            [void]$p.WaitForExit(1000)
        }
        $exitCode = if ($p.HasExited) { $p.ExitCode } else { $null }
        $outText = if ($stdout.Wait(1000)) { $stdout.Result } else { $null }
        $errText = if ($stderr.Wait(1000)) { $stderr.Result } else { $null }
    } finally {
        $p.Dispose()
        $sw.Stop()
    }

    $created = @{}
    foreach ($dir in $watchDirs) {
        $after = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue |
                   Select-Object -ExpandProperty Name)
        $diff = @($after | Where-Object { $before[$dir] -notcontains $_ })
        if ($diff.Count -gt 0) { $created[$dir] = $diff }
    }
    $afterReg = Get-ItemProperty $regKey -ErrorAction SilentlyContinue | Out-String
    return @{
        pe_file = $pe.Name
        runtime_sec = [math]::Round($sw.Elapsed.TotalSeconds, 2)
        exit_code = $exitCode
        stdout = $outText
        stderr = $errText
        timed_out = $timedOut
        root_pid = $rootId
        samples = $samples
        warnings = @($warnings.Values)
        child_processes = @($children.Values)
        network_connections = @($conns.Values)
        files_created = $created
        registry_autorun_changed = ($beforeReg -ne $afterReg)
    }
}

try {
    $result = Get-SampleBehavior
} catch {
    $cause = $_.Exception.GetBaseException()
    $result = @{ error = $cause.Message }
    if ($cause -is [System.ComponentModel.Win32Exception]) {
        $result.winerror = $cause.NativeErrorCode
    }
}

try {
    $temporary = 'C:\ra\behavior.json.tmp'
    $result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $temporary -Encoding UTF8 -ErrorAction Stop
    Move-Item -LiteralPath $temporary -Destination 'C:\ra\behavior.json' -ErrorAction Stop
} finally {
    if ($CloseWhenDone) {
        & "$env:SystemRoot\System32\shutdown.exe" /s /t 0
    }
}
