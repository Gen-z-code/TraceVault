<#
.SYNOPSIS
  Observe network activity of a running TraceVault process tree (Windows, no admin needed).

.DESCRIPTION
  Samples TCP connections and UDP endpoints owned by tracevault.exe and every
  descendant process (WebView2 msedgewebview2.exe children) every -IntervalSeconds
  for -DurationSeconds, then writes a JSON summary. Loopback addresses are
  reported separately from non-loopback ones. Short-lived connections that open
  and close between two samples can be missed; this is sampling, not a capture.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\observe-network.ps1 -Exe src-tauri\target\release\tracevault.exe -DurationSeconds 180 -Out net.json
  powershell -File scripts\observe-network.ps1 -AttachName tracevault -DurationSeconds 180 -Out net.json
#>
param(
  [string]$Exe,
  [string]$AttachName = "",
  [int]$DurationSeconds = 180,
  [int]$IntervalSeconds = 2,
  [string]$Out = "network-observation.json",
  [switch]$LeaveRunning
)

$ErrorActionPreference = "Stop"

function Get-Tree([int]$RootId) {
  $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine
  $ids = New-Object System.Collections.Generic.HashSet[int]
  [void]$ids.Add($RootId)
  do {
    $added = $false
    foreach ($p in $all) {
      if ($ids.Contains([int]$p.ParentProcessId) -and -not $ids.Contains([int]$p.ProcessId)) {
        [void]$ids.Add([int]$p.ProcessId); $added = $true
      }
    }
  } while ($added)
  $names = @{}
  foreach ($p in $all) {
    if ($ids.Contains([int]$p.ProcessId)) {
      $role = "browser"
      if ($p.CommandLine -match '--type=([a-z-]+)') { $role = $Matches[1] }
      if ($p.CommandLine -match '--utility-sub-type=([A-Za-z.]+)') { $role = "$role/$($Matches[1])" }
      if ($p.Name -ne "msedgewebview2.exe") { $role = "app" }
      $names[[int]$p.ProcessId] = "$($p.Name) [$role]"
    }
  }
  return $names
}

function Test-Loopback([string]$a) {
  return ($a -eq "::1" -or $a -like "127.*" -or $a -eq "0.0.0.0" -or $a -eq "::" -or $a -eq "*")
}

if ($Exe) {
  $proc = Start-Process -FilePath (Resolve-Path $Exe) -PassThru
  $started = $true
} elseif ($AttachName) {
  $proc = Get-Process -Name $AttachName | Sort-Object StartTime | Select-Object -First 1
  $started = $false
} else { throw "Give -Exe or -AttachName" }

$rootId = $proc.Id
$tcp = @{}; $udp = @{}; $procNames = @{}
$deadline = (Get-Date).AddSeconds($DurationSeconds)
$samples = 0
while ((Get-Date) -lt $deadline) {
  if (-not (Get-Process -Id $rootId -ErrorAction SilentlyContinue)) { break }
  $tree = Get-Tree $rootId
  foreach ($k in $tree.Keys) { $procNames[$k] = $tree[$k] }
  $pids = [int[]]$tree.Keys
  foreach ($c in (Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess })) {
    $key = "$($c.RemoteAddress):$($c.RemotePort)|$($c.OwningProcess)|$($c.State)"
    if (-not $tcp.ContainsKey($key)) {
      $tcp[$key] = [ordered]@{ remote = "$($c.RemoteAddress):$($c.RemotePort)"; local = "$($c.LocalAddress):$($c.LocalPort)"; state = "$($c.State)"; pid = $c.OwningProcess; process = $tree[[int]$c.OwningProcess]; loopback = (Test-Loopback $c.RemoteAddress); first_seen = (Get-Date).ToUniversalTime().ToString("o") }
    }
  }
  foreach ($u in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess })) {
    $key = "$($u.LocalAddress):$($u.LocalPort)|$($u.OwningProcess)"
    if (-not $udp.ContainsKey($key)) {
      $udp[$key] = [ordered]@{ local = "$($u.LocalAddress):$($u.LocalPort)"; pid = $u.OwningProcess; process = $tree[[int]$u.OwningProcess]; first_seen = (Get-Date).ToUniversalTime().ToString("o") }
    }
  }
  $samples++
  Start-Sleep -Seconds $IntervalSeconds
}

$external = @($tcp.Values | Where-Object { -not $_.loopback -and $_.state -ne "Listen" -and $_.state -ne "Bound" })
$result = [ordered]@{
  observed_at = (Get-Date).ToUniversalTime().ToString("o")
  duration_seconds = $DurationSeconds
  interval_seconds = $IntervalSeconds
  samples = $samples
  root_pid = $rootId
  processes = $procNames.GetEnumerator() | ForEach-Object { [ordered]@{ pid = $_.Key; name = $_.Value } }
  tcp_non_loopback = $external
  tcp_loopback_or_listening = @($tcp.Values | Where-Object { $_.loopback -or $_.state -eq "Listen" -or $_.state -eq "Bound" })
  udp_endpoints = @($udp.Values)
  verdict = $(if ($external.Count -eq 0) { "no non-loopback TCP connections observed" } else { "$($external.Count) non-loopback TCP connection(s) observed" })
}
$result | ConvertTo-Json -Depth 6 | Out-File -FilePath $Out -Encoding utf8
Write-Output $result.verdict
Write-Output "processes: $($procNames.Count); samples: $samples; udp endpoints: $($udp.Count)"
if ($started -and -not $LeaveRunning) { Stop-Process -Id $rootId -ErrorAction SilentlyContinue }
