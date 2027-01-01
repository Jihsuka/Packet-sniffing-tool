[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path (Get-Location) 'samples/windows-sampler'),
    [int]$IntervalSeconds = 1,
    [int]$DurationSeconds = 0,
    [switch]$Once
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$attributionPath = Join-Path $OutputDirectory "attribution-$stamp.tsv"
$metadataPath = Join-Path $OutputDirectory "metadata-$stamp.txt"
$startedUtc = (Get-Date).ToUniversalTime()

function Format-Time([datetime]$value) {
    if ($null -eq $value) { return (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff') }
    return $value.ToString('yyyy-MM-ddTHH:mm:ss.fff')
}

function Clean([string]$value) {
    if ($null -eq $value) { return '' }
    return ($value -replace "`t", ' ' -replace "`r", ' ' -replace "`n", ' ').Trim()
}

function Test-VpnInterface([string]$alias, $adapters) {
    if ([string]::IsNullOrWhiteSpace($alias)) { return $false }
    $pattern = '(?i)(vpn|wireguard|openvpn|tap|tun|wanaclient|pptp|l2tp|tailscale|zerotier)'
    $adapter = $adapters | Where-Object { $_.Name -eq $alias -or $_.InterfaceDescription -eq $alias } | Select-Object -First 1
    if ($adapter) {
        return (($adapter.Name + ' ' + $adapter.InterfaceDescription) -match $pattern)
    }
    return ($alias -match $pattern)
}

function Test-VpnRoute([string]$remote, $adapters) {
    if ([string]::IsNullOrWhiteSpace($remote)) { return $false }
    if ($remote -in @('0.0.0.0', '::')) { return $false }
    try {
        $route = Find-NetRoute -RemoteIPAddress $remote -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $route) { return (Test-VpnInterface $route.InterfaceAlias $adapters) }
    } catch {
        # Route lookup is best-effort; the connection remains in the log with false.
    }
    return $false
}

function Write-Event($path, $start, $end, $processId, $process, $image, $localIp, $localPort, $remoteIp, $remotePort, $protocol, $vpn) {
    $line = @(
        (Format-Time $start),
        (Format-Time $end),
        [string]$processId,
        (Clean $process),
        (Clean $image),
        (Clean $localIp),
        [string]$localPort,
        (Clean $remoteIp),
        [string]$remotePort,
        (Clean $protocol),
        ($(if ($vpn) { 'true' } else { 'false' }))
    ) -join "`t"
    Add-Content -LiteralPath $path -Value $line -Encoding UTF8
}

$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
$vpnAdapters = @($adapters | Where-Object {
    ($_.Name + ' ' + $_.InterfaceDescription) -match '(?i)(vpn|wireguard|openvpn|tap|tun|wanaclient|pptp|l2tp|tailscale|zerotier)'
} | Select-Object -ExpandProperty Name)
$vpnAdapterText = if ($vpnAdapters.Count -gt 0) { $vpnAdapters -join ';' } else { 'none' }

@(
    'start	end	pid	process	image	localIp	localPort	remoteIp	remotePort	protocol	vpn'
) | Set-Content -LiteralPath $attributionPath -Encoding UTF8

@(
    "sampler=Get-NetTCPConnection + process table",
    "startedUtc=$($startedUtc.ToString('o'))",
    "host=$env:COMPUTERNAME",
    "timeZone=$((Get-TimeZone).Id)",
    "intervalSeconds=$IntervalSeconds",
    "vpnAdapters=$vpnAdapterText",
    "vpnPattern=vpn|wireguard|openvpn|tap|tun|wanaclient|pptp|l2tp|tailscale|zerotier",
    "capturePoint=host-side socket-table sample; not a packet capture",
    "tcpOnly=true",
    "udpAttribution=not available from Get-NetUDPEndpoint (local endpoint only; no remote)",
    "note=TCP connections only. UDP attribution needs ETW/EDR/manual mapping."
) | Set-Content -LiteralPath $metadataPath -Encoding UTF8

function Get-ConnectionMap {
    $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $_.OwningProcess -gt 0 -and $_.RemotePort -gt 0 -and $_.RemoteAddress -notin @('0.0.0.0', '::') }
    $result = @{}
    foreach ($c in $tcp) {
        $key = "$($c.LocalAddress)|$($c.LocalPort)|$($c.RemoteAddress)|$($c.RemotePort)|$($c.OwningProcess)"
        $result[$key] = $c
    }
    return $result
}

if ($Once) {
    $now = Get-Date
    $connections = Get-ConnectionMap
    foreach ($key in @($connections.Keys)) {
        $c = $connections[$key]
        $process = $null
        $image = ''
        try {
            $p = Get-Process -Id $c.OwningProcess -ErrorAction Stop
            $process = $p.ProcessName
            $image = $p.Path
        } catch {
            $process = "pid:$($c.OwningProcess)"
        }
        $vpn = Test-VpnRoute $c.RemoteAddress $adapters
        Write-Event $attributionPath $c.CreationTime $now $c.OwningProcess $process $image `
            $c.LocalAddress $c.LocalPort $c.RemoteAddress $c.RemotePort 'TCP' $vpn
    }
    Write-Output "Wrote $attributionPath ($($connections.Count) current TCP connections)"
    Write-Output "Wrote $metadataPath"
    exit 0
}

$deadline = if ($DurationSeconds -gt 0) { (Get-Date).AddSeconds($DurationSeconds) } else { [datetime]::MaxValue }
$active = @{}
try {
    while ((Get-Date) -lt $deadline) {
        $now = Get-Date
        $current = Get-ConnectionMap
        $vpnCache = @{}

        foreach ($key in @($current.Keys)) {
            $c = $current[$key]
            if (-not $active.ContainsKey($key)) {
                $process = $null
                $image = ''
                try {
                    $p = Get-Process -Id $c.OwningProcess -ErrorAction Stop
                    $process = $p.ProcessName
                    $image = $p.Path
                } catch {
                    $process = "pid:$($c.OwningProcess)"
                }
                if ($null -eq $c.CreationTime) { $start = $now } else { $start = $c.CreationTime }
                $active[$key] = @{
                    Start = $start
                    Last = $now
                    Pid = $c.OwningProcess
                    Process = $process
                    Image = $image
                    LocalIp = $c.LocalAddress
                    LocalPort = $c.LocalPort
                    RemoteIp = $c.RemoteAddress
                    RemotePort = $c.RemotePort
                }
            } else {
                $active[$key].Last = $now
            }
        }

        foreach ($key in @($active.Keys)) {
            if (-not $current.ContainsKey($key)) {
                $e = $active[$key]
                $vpn = if ($vpnCache.ContainsKey($e.RemoteIp)) {
                    $vpnCache[$e.RemoteIp]
                } else {
                    $v = Test-VpnRoute $e.RemoteIp $adapters
                    $vpnCache[$e.RemoteIp] = $v
                    $v
                }
                Write-Event $attributionPath $e.Start $e.Last $e.Pid $e.Process $e.Image `
                    $e.LocalIp $e.LocalPort $e.RemoteIp $e.RemotePort 'TCP' $vpn
                $active.Remove($key)
            }
        }

        Start-Sleep -Seconds $IntervalSeconds
    }
} finally {
    foreach ($key in @($active.Keys)) {
        $e = $active[$key]
        $vpn = Test-VpnRoute $e.RemoteIp $adapters
        Write-Event $attributionPath $e.Start $e.Last $e.Pid $e.Process $e.Image `
            $e.LocalIp $e.LocalPort $e.RemoteIp $e.RemotePort 'TCP' $vpn
    }
    Write-Output "Wrote $attributionPath"
    Write-Output "Wrote $metadataPath"
}