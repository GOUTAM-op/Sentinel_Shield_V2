@(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Type -in 1,28 } | Select-Object -First 600 Entry,Data) | ConvertTo-Json -Compress
