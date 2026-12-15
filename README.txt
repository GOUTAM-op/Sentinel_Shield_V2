SentinelShield 0.3.0 (prototype)
A Windows app that watches web traffic, user sign-ins and attack patterns on this PC.

RUN
  Open SentinelShield-win-x64\SentinelShield.exe (Windows 10/11 x64, no install needed).
  SmartScreen may warn because the exe is unsigned: More info > Run anyway.
  For full results, right-click it and choose Run as administrator (the Security log needs it).

WHAT'S NEW IN 0.3.0
  - Response page: block an attacking address at the Windows Firewall (asks for your approval, needs
    administrator, refuses private/loopback addresses), unblock later, full audit log.
  - Runs in the system tray, optional start with Windows, desktop notifications for critical/high findings.
  - New detections: Defender threat detections, new services, scheduled tasks, large upload bursts,
    DNS tunneling names, new listening ports.
  - Alerts: filter by severity and status, close alerts. Incidents: export a report (HTML), close incident.
  - Overview status banner and top findings. Settings page (notifications, tray, startup, thresholds, AI model).

PAGES
  Overview, Alerts, Incidents, Web traffic, Users, Attacks, Network, Processes, Response,
  System hardening, Settings.

NOTES
  - Port scan detection needs Windows Firewall drop logging; the Attacks page has a button to turn it on.
  - Findings are leads to review, not proof of an attack. Nothing is blocked without your approval.
  - Data stays on this PC: %APPDATA%\SentinelShield\ (store.json, settings.json).
  - AI analyst uses local Ollama (ollama pull llama3.1); change the model in Settings.
  - Installer: cd src, npm install, npm run dist  ->  SentinelShield-Setup.exe

NOT INCLUDED: packet capture, a Windows service that runs before sign-in, Sysmon, code signing.
