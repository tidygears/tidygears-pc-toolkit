TIDYGEARS PC TOOLKIT - portable Windows diagnostics & repair
============================================================

HOW TO USE
1. Copy the whole "TidyGearsPCToolkit" folder to a USB stick (or keep it on
   your own PC).
2. Double-click "Start TidyGears PC Toolkit.cmd". Approve the admin (UAC)
   prompt, or click "No" to run in limited mode.
3. First start: choose how you use it -
   - "Fix my own PC" = SIMPLE mode: plain words, one big button, technical
     pages and PowerShell commands hidden.
   - "I am an IT technician" = TECHNICIAN mode: everything.
   Switch any time at the bottom of the menu.
4. Connect your AI (once): pick Claude, ChatGPT or Gemini, paste your API
   key, choose where to keep it. The app checks the PC and the AI starts
   diagnosing and fixing right away.
5. Without AI everything still works: the scan, "Fix All Problems", the
   problem guides and all fixes. Press F5 anywhere to scan again.

AI HELPER / AI TECHNICIAN (Claude, ChatGPT or Gemini)
- Each person uses their OWN AI account and API key:
    Claude (Anthropic) - console.anthropic.com, pay per use.
                         Best at multi-step fixing (model Claude Opus 5.5).
    ChatGPT (OpenAI)   - platform.openai.com/api-keys, pay per use.
    Google Gemini      - aistudio.google.com/apikey, has a free tier.
  (A ChatGPT Plus or claude.ai subscription does NOT include an API key.)
  For ChatGPT and Gemini the app picks the newest strong model the key can
  use; you can see it at the top of the chat.
- The AI reads the scan results, investigates the PC itself (runs checks,
  reads event logs, looks at running apps, services, network, programs),
  decides what is wrong and fixes it with the toolkit's fixes (technician
  mode: also PowerShell commands).
- YOU APPROVE EVERY CHANGE: each fix shows the AI's reason first. For list
  fixes (close apps, startup items...) you see the AI's choice and can
  change it. Read-only investigation runs without asking.
  Options: "Start the AI automatically when the app opens" (on by default
  in simple mode) and "Run safe AUTO-FIX fixes without asking" (off).
- After fixing, the AI re-checks and gives a summary.
- Remember the key: "On this computer" (encrypted by Windows for this
  user, best for your own PC), "On this USB, with a PIN" (AES-256, works
  on every PC - for technicians), or "Do not save".
  Settings are kept in settings.json next to the app.
- Cost: shown in the chat for Claude (typically cents to about $0.50 per
  diagnosis); ChatGPT/Gemini show token counts - check your provider bill.
- Privacy: the PC's diagnostic data (computer/user name, IPs, programs,
  running apps, error logs) is sent to the AI service you chose. Use it
  only where you are allowed to.

BEFORE / AFTER SNAPSHOT AND UNDO (page "Changes" / "What changed")
- After the first check, a "before" snapshot is saved automatically: the
  health results plus ~250 settings (services, firewall, network/DNS/proxy,
  printers, startup apps, hosts file, scheduled tasks, Windows Update
  settings, page file/TRIM/recovery, broken devices, installed programs,
  free disk space).
- If running as admin, a Windows restore point is also created before the
  first fix (can be switched off on the Changes page).
- Every fix - by you, by "Fix All Problems" or by the AI - is recorded with
  exactly what it changed, e.g. "DNS servers on Wi-Fi: 10.0.0.1 ->
  automatic". Changed settings have an UNDO button. Deleted files, closed
  apps and removed programs cannot be undone (marked as such).
- "Re-check and compare" scans again and shows: health score before ->
  now, problems Fixed / New / Still there, and any OTHER setting that
  changed since the snapshot (by Windows, the user or programs).
- "Save comparison report" = HTML before/after report for the ticket.
- Saved in Reports\Snapshots, so after a restart the comparison continues
  (for 48 hours). "Take a new 'before' snapshot" starts over.

TOOLS PAGE (menu "Tools")
- Updates: "Check app updates" lists outdated programs (via winget, built
  into Windows) - tick the ones to update, they update in their own window.
  "Check driver updates" asks Windows Update for newer drivers (admin).
  "Maker's driver page" opens Dell / HP / Lenovo support (serial number is
  copied for you); "Open maker tool" if Dell Command Update / HP Support
  Assistant / Lenovo System Update is installed.
- Internet & Wi-Fi test: download / upload speed (Cloudflare, ~25 MB),
  ping, jitter, packet loss, router vs internet, Wi-Fi signal / band /
  channel / crowding, plus "Watch connection 60 s" - a live graph that
  shows drops and says whether they are LOCAL (Wi-Fi/router) or the
  internet line.
- Add a printer: searches this network AND the printer networks this PC
  already uses (ports 9100 / 631 / 515), shows names and which are already
  installed, installs with a matching driver (the maker's driver if it is
  on the PC, otherwise the Windows PCL6 class driver), offers a test page.
  "Add by IP address" for printers that don't answer the search (admin).
- New PC setup (Technician mode): checklist for new/reinstalled PCs -
  activation, updates, drivers, company apps, Office, OneDrive backup,
  BitLocker, antivirus/firewall, time zone, computer name rule, domain /
  Entra join, System Restore, pending restart - each with a fix button.
  "Edit the setup list" saves setup.json next to the app, e.g.:
    { "Apps": [ { "Name": "Google Chrome", "Id": "Google.Chrome" } ],
      "TimeZone": "Eastern Standard Time",
      "ComputerNamePattern": "^LAP\\d{2}-",
      "RequireBitLocker": true, "RequireOneDriveBackup": true }
  (App Ids: run  winget search <name>  in a command prompt.)

SEND TO IT (button at the top)
- The user types what is wrong; the app adds a screenshot, the full check
  report, what the AI found and what was changed.
- "Email IT" opens an Outlook draft with everything attached (or the mail
  app, with the files in a folder to attach). "Send to Teams" posts it to
  a Teams / Power Automate / webhook link. The IT address and link are
  remembered. Packages are kept in Reports\Sent.

FILE BACKUP CHECK
- Part of every scan: are Desktop / Documents / Pictures backed up by
  OneDrive? Is File History or another backup program (Acronis, Veeam...)
  in use? "Backup settings" opens the right Windows page.

LIGHT / DARK THEME
- The sun / moon button at the top switches the theme (the app restarts).

NEW IN 2.0
- Modern dark design: animated health-score ring, live scan progress,
  area tiles, finding cards with filters and search, toast notifications,
  smooth page transitions, sharp on high-DPI screens.
- Scans and fixes run in the background - the window never freezes.
- "YOU CHOOSE" fixes show a checkbox list first and only act on what you
  tick:  Close apps to free RAM  |  Close busy apps (CPU)  |  Turn off
  startup apps (reversible, AV/VPN/driver items hidden)  |  Repair devices
  (remove + re-detect)  |  Clean hosts file (backup first)  |  Disable
  suspicious tasks  |  Uninstall programs.
  Apps are closed normally (like clicking X) so they can still ask to save;
  "force close" is only used if you tick it. Windows and security
  processes are never listed.

PAGES
- Dashboard ........... health score, problem/warning counts, area tiles,
                        Run Full Scan and Fix All Problems
- Findings ............ all results (33 check areas) as cards, filter by
                        Problems / Warnings / Info / Passed, by area, search
- Fix a Problem ....... 18 guides: pick what the user complains about
                        ("printer not printing", "no internet", "slow",
                        "Group Policy not applying", "security audit",
                        "read all logs"...). Runs the related checks, shows
                        a technician checklist and the recommended fixes.
- Quick Fixes & Tools . 44 repairs + 22 shortcuts to Windows admin tools.
- System Info ......... model, serial, BIOS, CPU, RAM, disks, network, security.
- Report .............. save an HTML report or copy a ticket summary.

FIXED AUTOMATICALLY BY "FIX ALL PROBLEMS" (safe, no decision needed)
Stuck print queue / stopped spooler, printer set to offline, flush DNS,
renew IP (DHCP failure), disabled network adapters, stopped core services
(incl. Windows Search, audio), audio services, clock out of sync, firewall
off / allowing all inbound, temp files, recovery environment disabled,
SSD TRIM off.

ONE CLICK, BUT YOU DECIDE (asks first)
Reset network stack, reset DNS to automatic, remove proxy, Wi-Fi power
saving, change printer IP/port, print test page, reset Windows Update,
DISM + SFC repair, disk scan, Group Policy repair (corrupt Registry.pol) +
gpupdate + gpresult report, repair domain trust, set network to Private,
disable SMBv1, turn off auto sign-in with stored password, resume paused
updates, page file to automatic, System Restore / restore point, clear
Teams cache, Defender update/scan, empty Recycle Bin, restart PC.

WHAT IT CHECKS
System: Windows version/support, uptime, pending restart, activation,
  page file, System Restore, WinRE, BIOS age, user profiles, temp profile.
Hardware: disk space, drive health (SMART/wear/errors), HDD vs SSD, TRIM,
  RAM & CPU load, power plan, temperature, battery health, Device Manager
  errors, missing graphics driver, sound devices.
Network: adapters, DHCP/169.254, gateway, internet, DNS, proxy, Wi-Fi
  signal & power saving, VPN, Public/Private profile, mapped drives, IPv6.
Security: antivirus (multiple/off/outdated/threats/dangerous exclusions),
  firewall (profiles, default inbound, risky ports open on Public, RDP/NLA),
  SMBv1, UAC, SmartScreen, BitLocker, TPM, Secure Boot, hosts file, guest
  account, auto sign-in password, remote access tools, unsupported
  software, local admin rights, suspicious scheduled tasks, expiring
  device certificates.
Updates: last cumulative update, failed updates (error codes explained),
  paused updates, update policies (disabled / WSUS).
Domain: trust relationship, Entra ID join & sign-in token, Group Policy
  errors, corrupted Registry.pol.
Logs & reports: blue screens (stop codes explained), unexpected shutdowns,
  disk/NTFS/WHEA errors, app crashes, ALL System/Application errors of the
  last 7 days (36 known event IDs explained, noise filtered), Reliability
  Monitor stability index, failed installs, Windows error reports.
Apps: Office version, Outlook OST size, Teams cache, OneDrive not running,
  startup programs, file backup (OneDrive folders / File History / others).

SAFETY
- Nothing is changed until you click a fix and confirm it.
- Long repairs open in their own window so you can watch progress.
- Reports and an activity log are saved in the "Reports" folder here
  (or on the Desktop if this folder is read-only).

COMPATIBILITY
- Windows 10 / 11 (and Server 2016+). Not Windows 7/8.1, not Mac/Linux.
- If Group Policy only allows signed scripts, sign TidyGearsPC.ps1 with your
  company code-signing certificate.
- Optional single EXE: PS2EXE module
  (Invoke-PS2EXE TidyGearsPC.ps1 TidyGearsPC.exe -noConsole -requireAdmin).
- Console mode: "Quick Scan (console report).cmd" or
  powershell -ExecutionPolicy Bypass -File TidyGearsPC.ps1 -Cli
