$r=@()
try{foreach($p in Get-NetFirewallProfile){$r+=[pscustomobject]@{c='Windows Firewall ('+$p.Name+')';ok=[bool]$p.Enabled;d=$(if($p.Enabled){'Enabled'}else{'Disabled'})}}}catch{}
try{$m=Get-MpComputerStatus;$r+=[pscustomobject]@{c='Defender real-time protection';ok=[bool]$m.RealTimeProtectionEnabled;d=$(if($m.RealTimeProtectionEnabled){'On'}else{'Off'})};$r+=[pscustomobject]@{c='Defender signatures';ok=($m.AntivirusSignatureAge -le 3);d=[string]$m.AntivirusSignatureAge+' days old'}}catch{}
try{$v=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections;$r+=[pscustomobject]@{c='Remote Desktop';ok=($v -eq 1);d=$(if($v -eq 1){'Disabled'}else{'Enabled: confirm it is needed'})}}catch{}
try{$s=(Get-SmbServerConfiguration).EnableSMB1Protocol;$r+=[pscustomobject]@{c='SMBv1 (legacy file sharing)';ok=(-not $s);d=$(if($s){'Enabled'}else{'Disabled'})}}catch{}
try{$u=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA;$r+=[pscustomobject]@{c='User Account Control';ok=($u -eq 1);d=$(if($u -eq 1){'Enabled'}else{'Disabled'})}}catch{}
@($r)|ConvertTo-Json -Compress
