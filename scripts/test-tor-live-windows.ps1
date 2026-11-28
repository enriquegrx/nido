#Requires -Version 7.4
param([string]$Binary = $env:NEUTRINO_BIN)

$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
if (!$Binary) { $Binary = 'target/debug/neutrino.exe' }
$Binary = (Resolve-Path -LiteralPath $Binary).Path
$curl = Join-Path $env:SystemRoot 'System32/curl.exe'
$work = [IO.Directory]::CreateTempSubdirectory('nido-tor-').FullName
$dataDir = Join-Path $work 'nido'
$password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("nido:$password"))

function Invoke-NidoRpc([string]$Method) {
    $body = @{ jsonrpc = '2.0'; id = 1; method = $Method; params = @() } | ConvertTo-Json -Compress
    $response = Invoke-RestMethod -Uri "http://127.0.0.1:$rpcPort/" -Method Post -NoProxy `
        -Headers @{ Authorization = "Basic $auth" } -ContentType 'application/json' -Body $body -TimeoutSec 5
    if ($null -ne $response.error) { throw "Nido RPC failed for $Method" }
    return $response.result
}

try {
    foreach ($phase in 'fresh', 'reopened') {
        if ($phase -eq 'reopened') {
            $cache = Get-Item -LiteralPath (Join-Path $dataDir 'arti/cache/dir.sqlite3')
            if ($cache.Length -eq 0) { throw 'Tor did not persist its directory cache' }
        }

        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        try {
            $listener.Start()
            $rpcPort = $listener.LocalEndpoint.Port
        } finally {
            $listener.Stop()
        }
        $service = Start-Process -FilePath $Binary -ArgumentList @(
            '--no-browser', '--tor', '--network', 'regtest', '--peers', '127.0.0.1',
            '--data-dir', ("`"$dataDir`""), '--listen-port', $rpcPort
        ) -Environment @{ NIDO_RPC_PASSWORD = $password } -PassThru `
            -RedirectStandardOutput (Join-Path $work "$phase.stdout") -RedirectStandardError (Join-Path $work "$phase.stderr")
        try {
            # Keep a handle to this exact process for the exit-code check after RPC shutdown.
            $null = $service.Handle
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $state = 'starting'
            while ($timer.Elapsed.TotalSeconds -lt 240) {
                if ($service.HasExited) { throw "Nido exited during $phase bootstrap (code $($service.ExitCode))" }
                try { $state = (Invoke-NidoRpc 'getappinfo').tor.state }
                catch { Start-Sleep -Seconds 2; continue }
                if ($state -eq 'ready') { break }
                if ($state -eq 'failed') { throw "Tor bootstrap failed ($phase)" }
                Start-Sleep -Seconds 2
            }
            if ($state -ne 'ready') { throw "Timed out waiting for Tor ($phase)" }

            # For this CLI instance the only other loopback listener is the embedded SOCKS proxy.
            $ports = @(Get-NetTCPConnection -OwningProcess $service.Id -LocalAddress '127.0.0.1' -State Listen |
                Where-Object LocalPort -ne $rpcPort | Select-Object -ExpandProperty LocalPort)
            if ($ports.Count -ne 1) { throw "Cannot identify Nido's SOCKS listener ($phase)" }
            $torCurl = @('-q', '-fsS', '--noproxy', '', '--socks5-hostname', "127.0.0.1:$($ports[0])",
                '--max-time', '90', '--retry', '1')
            $check = & $curl @torCurl 'https://check.torproject.org/api/ip'
            if ($LASTEXITCODE -ne 0) { throw "Tor HTTPS check failed ($phase, curl $LASTEXITCODE)" }
            try { $isTor = ($check | ConvertFrom-Json).IsTor } catch { throw 'Invalid Tor check response' }
            if ($isTor -isnot [bool] -or !$isTor) { throw "Tor Project did not confirm a Tor exit ($phase)" }
            $onion = 'http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/'
            $status = & $curl @torCurl '-o' 'NUL' '-w' '%{http_code}' $onion
            if ($LASTEXITCODE -ne 0 -or $status -notmatch '^(200|301|302|307|308)$') {
                throw "Tor Project onion check failed ($phase, HTTP $status, curl $LASTEXITCODE)"
            }
            Invoke-NidoRpc 'stop' | Out-Null
            if (!$service.WaitForExit(30000) -or $service.ExitCode -ne 0) { throw "Nido did not stop cleanly ($phase)" }
            Write-Host "PASS $phase Tor bootstrap, HTTPS IsTor=true, Tor Project onion HTTP $status"
        } finally {
            if (!$service.HasExited) { $service.Kill($true); $service.WaitForExit() }
            $service.Dispose()
        }
    }
} finally {
    Remove-Item -Recurse -Force -LiteralPath $work
}
