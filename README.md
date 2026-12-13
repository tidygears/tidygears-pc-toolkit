# TidyGears PC Toolkit

**Portable Windows diagnostics & repair — like having an IT technician on a USB stick.**

Scan a Windows PC, see what's wrong in plain words, and fix it with one click — with an optional **AI Technician** that investigates and fixes problems while **you approve every change**.

Nothing is installed. Copy the folder, double-click, done.

> Made by **[TidyGears](https://tidygears.com)** · Free for personal use · [Commercial license](COMMERCIAL-LICENSE.md) for businesses and IT professionals

---

## ✨ Highlights

- **Health score in one click** — 33 check areas: system, hardware, network, security, updates, domain, logs and apps
- **"Fix All Problems"** — safe fixes run automatically (print queue, DNS, DHCP, stopped services, clock, temp files, TRIM...)
- **44 one-click repairs + 22 shortcuts** to Windows admin tools — risky ones always ask first
- **18 problem guides** — "printer not printing", "no internet", "slow PC", "Group Policy not applying", "security audit"...
- **Before / after snapshot with UNDO** — every change is recorded, and changed settings can be undone
- **AI Technician** (optional) — works with **Claude, ChatGPT or Gemini** using your own API key; it runs checks, reads logs and suggests fixes, **you approve each one**
- **Tools** — app & driver updates, internet / Wi-Fi speed and stability test, find & add network printers, new-PC setup checklist
- **Send to IT** — one button packages a screenshot, the full report and what changed for email or Teams
- **Simple mode** for everyday users, **Technician mode** for IT pros · light / dark theme
- **Portable** — runs from a USB stick or network share; reports are saved next to the app

## 📸 Screenshots

_Add screenshots to `docs/screenshots/` (take them on a test PC — see the note below)._

<!--
![Dashboard](docs/screenshots/dashboard.png)
![Findings](docs/screenshots/findings.png)
![AI Technician](docs/screenshots/ai-technician.png)
-->

> **Privacy note for screenshots:** the app shows real computer names, user names, IP addresses and serial numbers. Take screenshots on a clean test PC, or blur those details before publishing.

## 🚀 Quick start

1. Download the latest **release zip** from the [Releases](../../releases) page and unzip it.
2. Copy the `TidyGearsPCToolkit` folder to a USB stick or anywhere on the PC.
3. Double-click **`Start TidyGears PC Toolkit.cmd`**.
   Approve the admin (UAC) prompt for full repairs, or click **No** to run in limited mode.
4. Choose **"Fix my own PC"** (Simple mode) or **"I am an IT technician"** (Technician mode).

**Console mode** (no window, saves an HTML report):
`Quick Scan (console report).cmd` — or `powershell -ExecutionPolicy Bypass -File TidyGearsPC.ps1 -Cli`

The full user guide is in [`TidyGearsPCToolkit/README.txt`](TidyGearsPCToolkit/README.txt).

### Requirements

- Windows 10 / 11, or Windows Server 2016+
- Windows PowerShell 5.1 (built into Windows)
- Not supported: Windows 7 / 8.1, macOS, Linux

### Windows / antivirus warnings

This is a PowerShell script started with `-ExecutionPolicy Bypass`, so Windows SmartScreen or antivirus may warn about it.
The full source code is in this repository — read it before running. Each release lists a **SHA-256 checksum** so you can verify your download:

```powershell
Get-FileHash .\TidyGears-PC-Toolkit-v2.0.zip -Algorithm SHA256
```

If your company only allows signed scripts, sign `TidyGearsPC.ps1` with your company code-signing certificate.

## 🤖 AI Technician

The AI is optional. Everything else works without it.

- Bring your own API key: **Claude** (Anthropic), **ChatGPT** (OpenAI) or **Gemini** (Google).
  A ChatGPT Plus or claude.ai subscription does **not** include an API key.
- Your key is stored only on your PC (encrypted by Windows), or on the USB with a PIN (AES-256), or not at all — your choice.
- Read-only investigation runs on its own; **every change needs your approval**.

**Privacy:** when you use the AI, the PC's diagnostic data (computer and user name, IPs, programs, running apps, error logs) is sent to the AI provider **you** choose. Use it only where you are allowed to.

## 🛡️ Safety

- Nothing changes until you click a fix and confirm it.
- A Windows restore point is created before the first fix (when run as admin).
- Changes are recorded with an undo option where possible. Deleted files, closed apps and removed programs cannot be undone and are clearly marked.

**Disclaimer:** this software changes system settings on Windows computers. It is provided **"as is", without warranty of any kind**. You use it at your own risk and are responsible for the changes you approve. Always keep backups of important data.

## 📄 License

**Free for personal and noncommercial use** under the [PolyForm Noncommercial License 1.0.0](LICENSE.md).

You may use it free if you are:
- fixing **your own** or your family's PCs
- a student, hobbyist or researcher
- a charity, school, public research organization or government institution (as described in the license)

**A commercial license is required** for any other use — for example:
- IT technicians, MSPs and repair shops using it on **client** PCs
- companies using it on **their own** business computers
- including it in a paid product or service

→ See **[COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)** or email **hello@tidygears.com**.

## 💬 Support & feedback

- Found a bug or have an idea? Open an **[Issue](../../issues)**.
- Security problem? Please read **[SECURITY.md](SECURITY.md)** — don't post it publicly.
- Need help fixing a PC or automating your business? **[tidygears.com](https://tidygears.com)**

---

Required Notice: Copyright (c) 2026 TidyGears (https://tidygears.com)
