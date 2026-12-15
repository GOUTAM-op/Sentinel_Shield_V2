$f = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
if (-not (Test-Path $f)) { '{"nolog":true}'; exit }
try { $l = Get-Content $f -Tail 6000 -ErrorAction Stop } catch { '{"nolog":true}'; exit }
$r = New-Object System.Collections.ArrayList
foreach ($x in $l) {
  if ($x.StartsWith('#')) { continue }
  $p = $x -split ' '
  if ($p.Count -ge 17 -and $p[2] -eq 'DROP' -and $p[16] -eq 'RECEIVE') { [void]$r.Add([pscustomobject]@{ t=$p[0]+'T'+$p[1]; ip=$p[4]; dp=$p[7] }) }
}
if ($r.Count -eq 0) { '[]' } else { @($r) | ConvertTo-Json -Compress }
