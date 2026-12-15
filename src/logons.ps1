$ev = New-Object System.Collections.ArrayList
$failed = $false
try {
  Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4720,4732;StartTime=(Get-Date).AddHours(-24)} -MaxEvents 3000 -ErrorAction Stop | ForEach-Object {
    $x = [xml]$_.ToXml(); $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $u = $d['TargetUserName']
    if ($_.Id -eq 4624 -or $_.Id -eq 4625) {
      if (-not $u -or $u.EndsWith('$') -or ($u -in 'SYSTEM','LOCAL SERVICE','NETWORK SERVICE','ANONYMOUS LOGON') -or $u -like 'DWM-*' -or $u -like 'UMFD-*') { return }
    }
    [void]$ev.Add([pscustomobject]@{ id=$_.Id; t=$_.TimeCreated.ToString('o'); u=$u; ip=$d['IpAddress']; lt=$d['LogonType']; by=$d['SubjectUserName'] })
  }
} catch { $failed = $true }
if ($failed) { '{"err":true}' } elseif ($ev.Count -eq 0) { '[]' } else { @($ev) | ConvertTo-Json -Compress }
