<p align="center">
  <h1 align="center">SpotX+</h1>
  <p align="center">
    <strong>A highly streamlined, zero-telemetry Spotify Desktop Ad Blocker for Windows.</strong>
    <br />
    <br />
    <a href="#-quick-installation">Quick Install</a>
    •
    <a href="#-features">Features</a>
    •
    <a href="#-security--audit-verdict">Security Audit</a>
    •
    <a href="#-cli-parameters">CLI Parameters</a>
    •
    <a href="#-license">License</a>
  </p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-10%2F11-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows 10/11" />
  <img src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=for-the-badge&logo=powershell&logoColor=white" alt="PowerShell 5.1+" />
  <img src="https://img.shields.io/badge/Telemetry-DISABLED-brightgreen?style=for-the-badge" alt="Telemetry Disabled" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="MIT License" />
</p>

---

## ⚡ Quick Installation

Run PowerShell as Administrator or regular user and execute the following single command:

```powershell
iwr https://raw.githubusercontent.com/Mehmetyll/SpotX-Plus/main/SpotX+.ps1 -UseBasicParsing | iex
```

Or download and double-click `SpotX+.bat` from the latest release.

> [!IMPORTANT]
> **Spotify itself is downloaded from SpotX's download server** (`loadspot.amd64fox1.workers.dev`), not from spotify.com. SpotX+ does not run that server.
>
> - SpotX+ checks the digital signature of the file and only runs it if it was signed by **Spotify AB**. Anything else is deleted without being run.
> - If the download fails, the problem is most likely on that server. SpotX+ tries 3 times and then stops; please try again later.
> - Reinstalling replaces Spotify's `Apps` folder, so Spicetify themes and extensions have to be applied again.

---

## ✨ Features

- 🚫 **Blocks all Audio, Video, and Banner Ads** inside the Spotify desktop client.
- 🔒 **Zero Telemetry & Tracking** — Completely removes third-party background reporting scripts present in legacy patchers (`checkVersion.js`).
- 🔄 **Auto-Update Blocking** — Prevents Spotify from silently auto-updating and breaking your patches.
- ⚡ **Single-Command & Zero Hassle** — Runs completely automated without requiring manual Y/N user prompts.
- 🏬 **Automatic MS Store Spotify Removal** — Auto-detects and replaces unsupported Microsoft Store Spotify versions with the official desktop edition.
- 🧹 **Cleaner Interface** — Hides the home page ad banner and the "Upgrade to Premium" menu item.
- 🔏 **Verified Installer** — Spotify is only installed if the downloaded file is signed by Spotify AB.

---

## 🛡️ Security & Code Audit Verdict

SpotX+ was built following a deep reverse-engineering audit of legacy Spotify patching tools.

| Area | Status | Description |
|---|---|---|
| **Malware / Malware Scanning** | ✅ **Clean** | No packed binaries, no obfuscation, no trojans. 100% open-source PowerShell & JS. |
| **Telemetry / Tracking** | 🔒 **Disabled** | SpotX+ contains no analytics or tracking and does not collect or send any data about you. |
| **Script & Patches** | ✅ **This repository only** | The script, `patches.json` and `versions.json` are loaded only from this repository. |
| **Spotify Installer** | 🔏 **Signature checked** | Downloaded from SpotX's server and only run if signed by Spotify AB. |
| **Windows Defender** | ✅ **Untouched** | Does not alter OS security settings or force Windows Defender exclusions. |

---

## 💻 CLI Parameters

You can pass parameters to `SpotX+.ps1` for custom behavior:

```powershell
# Patch and automatically launch Spotify when finished:
.\SpotX+.ps1 -LaunchAfter

# Allow Spotify to auto-update normally:
.\SpotX+.ps1 -NoUpdateBlock

# Patch existing Spotify without downloading an installer:
.\SpotX+.ps1 -SkipInstall
```

---

## 📁 Repository Structure

```
SpotX+/
├── SpotX+.ps1           # Core PowerShell patcher script
├── SpotX+.bat           # One-click Windows batch launcher
├── versions.json        # Spotify installer version manifest
├── GITHUB_SETUP.md      # Self-hosting documentation
└── patches/
    └── patches.json     # Ad-blocking and UI patch definitions
```

---

## ⚠️ Disclaimer

- **SpotX+** is an open-source educational project and is **not affiliated with or endorsed by Spotify AB**.
- SpotX+ is provided as-is under the MIT License for evaluation purposes.

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.

The patch engine and patch definitions come from [SpotX](https://github.com/SpotX-Official/SpotX) by amd64fox (MIT).
