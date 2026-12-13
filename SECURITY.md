# Security & Privacy

## Reporting a security problem

Please **do not** open a public issue for security problems.

Email **hello@tidygears.com** with:
- what you found and how to reproduce it
- the app version (shown in the app, e.g. 2.0)

You'll get a reply as soon as possible, and a fix will be released before details are made public.

## What the app does and does not do

- It **runs locally** on the PC. There is no TidyGears server and no telemetry.
- It contacts the internet only for:
  - connectivity and speed tests (Microsoft connection test, Cloudflare speed test)
  - the AI provider **you** choose (Anthropic, OpenAI or Google), only when you use the AI Technician
  - manufacturer support pages and web searches you choose to open (Dell, HP, Lenovo, Bing)
  - app and driver updates you choose to run (Windows winget / Windows Update)
  - "Send to IT": the Teams / Power Automate / webhook link **you** enter
- **API keys** are stored only on the PC: encrypted with Windows DPAPI for the current user, or with AES-256 and a PIN on the USB stick — or not stored at all.
- Reports, snapshots and the activity log are saved in the `Reports` folder next to the app.

## Verify your download

Each release lists a SHA-256 checksum. Check it in PowerShell:

```powershell
Get-FileHash .\TidyGears-PC-Toolkit-v2.0.zip -Algorithm SHA256
```

The value must match the one on the release page exactly.
