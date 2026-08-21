# DangerRoom365

**v1.0.2** · A native PowerShell + WPF adversary-emulation console for Microsoft 365 / Entra ID.

DangerRoom365 runs five realistic, MITRE ATT&CK-mapped attack scenarios against your own isolated M365 test tenant, generating authentic Defender XDR / Unified Audit Log / Graph telemetry so you can practice detection engineering and incident response against real signal — not a slide deck.

Inspired by the spirit of [SimuLand](https://simulandlabs.com), reimplemented as a self-contained, GUI-driven PowerShell framework focused specifically on Microsoft 365 / Entra ID.

---

## ⚠️ Scope & Safety — read this first

- **Lab tenant only.** Run this exclusively against a Microsoft 365 tenant you own and are explicitly authorized to test — e.g. an M365 E5 developer tenant. Never point it at a production tenant or one you don't administer.
- **Everything is prefix-scoped.** Every object DangerRoom365 creates (apps, service principals, users, inbox rules, files, sharing links) is named with `DANGERROOM_`. The Purge routine only ever touches objects matching that prefix.
- **In-app safety gate.** Mission controls stay disabled until you connect and explicitly check "I confirm this is an isolated, non-production lab tenant I own and am authorized to test."
- **No exploits, no external binaries.** Every action is a standard, fully-documented Microsoft Graph or Exchange Online operation — the same calls any admin already has. The "attack" is the *pattern and intent* (a secondary secret, a keyword-triggered forward, a burst of reads), not a vulnerability.

---

## What it simulates

| # | Mission | MITRE ATT&CK | Tags | Telemetry surface |
|---|---------|--------------|------|--------------------|
| 1 | Service Principal Backdoor | T1098.001 | `ENTRA` `GRAPH` | AuditLogs — Certificates & secrets management |
| 2 | BEC Inbox Forwarding | T1114.003 | `EXCHANGE` `UAL` | CloudAppEvents — New/Set-InboxRule |
| 3 | Illicit OAuth Consent Grant | T1528 | `ENTRA` `GRAPH` | AuditLogs — Consent to application |
| 4 | Graph API Tenant Recon | T1087.004 / T1069.003 | `GRAPH` | MicrosoftGraphActivityLogs |
| 5 | Mass External Sharing Spree | T1567.002 | `GRAPH` `UAL` | OfficeActivity — AnonymousLinkCreated |

Each mission's card in the GUI shows a plain-English summary; running it prints a **WHAT / WHY / WHERE** narrative plus a copyable KQL validation query to the Tactical Console and pins the query in the KQL Inspector panel.

---

## Prerequisites

- Windows 10/11
- PowerShell **7.4+** (`pwsh.exe`) — the script auto-relaunches itself with `-STA` if needed
- PowerShell modules (auto-installed on first run if missing, with your consent):
  - `Microsoft.Graph.Authentication`
  - `ExchangeOnlineManagement`
- A Global Administrator account (or a custom role covering Application/Directory/User write, OAuth-grant write, Conditional Access read, and SharePoint/OneDrive admin) **in the test tenant**
- At least one free license seat (E5 preferred; the script will fall back to E3/other if no E5 seat is free) for the lab mailbox user created in Mission 2

## Getting started

```powershell
git clone <this-repo>
cd DangerRoom365
.\DangerRoom365.ps1
```

1. Click **CONNECT TENANT** → sign in with your test-tenant admin account (Graph + Exchange Online consent prompts).
2. Check the isolation acknowledgement box.
3. Toggle one or more mission cards, then **INITIATE MISSION** — or skip selection and click **ENGAGE ALL MODULES**.
4. Watch the Tactical Console for the live narrative and KQL query.
5. When you're done, click **PURGE LAB DATA**, type `PURGE` to confirm, and everything tagged `DANGERROOM_` is removed.

Use the **Dry Run** checkbox to preview what each mission would do without touching the tenant.

## Audio

No audio is bundled (nothing here should ship copyrighted material). Drop your own legally obtained files into `.\Assets\`:

| File | Purpose |
|---|---|
| `xmen97_theme.mp3` *or* `.wav` | Looping startup theme |
| `sfx_scan.wav` | Plays when a mission launches |
| `sfx_complete.wav` | Plays when a mission sequence finishes |
| `sfx_hazard.wav` | Plays when the Purge modal opens |

Missing any file? The app falls back to native Windows system sounds automatically — nothing breaks.

## Why no background runspaces?

Graph SDK auth context doesn't reliably follow the connection across separate PowerShell runspaces. Rather than risk scenario functions silently failing with "not connected" errors in a background thread, missions run synchronously on the UI thread with a WPF dispatcher-pump (`Update-DRUIRender`) between steps, so the console still updates live and the window stays responsive without the added fragility of cross-runspace auth sharing.

## Teardown details

Purge removes, in order: app registrations + service principals (`DANGERROOM_*`), the lab mailbox's `DANGERROOM_ForwardingRule` inbox rule, the `DANGERROOM_User` account itself, and any `DANGERROOM_File_*` items in the admin's OneDrive (which also revokes their sharing links). Each step is independently wrapped in try/catch so a partial failure doesn't block the rest of cleanup — check the console for any red `[ERROR]` lines after a purge and re-run if needed.

## Roadmap ideas

- Export a run's console log + KQL set as a Sentinel workbook / Markdown detection-validation report
- Additional scenarios (device-code phishing, mailbox delegation abuse, Entra Connect sync abuse simulation)
- Optional Log Analytics workspace query-back to confirm each KQL query actually returns the generated event

## Changelog

**1.0.2** — Second review pass, focused on gaps the first pass missed:
- **Fixed:** the license lookup for Mission 2's lab mailbox matched `M365_E5`, which isn't a real Microsoft `skuPartNumber` — it's now `SPE_E5` / `DEVELOPERPACK_E5` / `ENTERPRISEPREMIUM` / `SPE_E3` / `ENTERPRISEPACK`. `DEVELOPERPACK_E5` specifically covers Microsoft 365 Developer Program tenants, a very common way to get a free "M365 E5" lab tenant — likely closer to what most people running this actually have.
- **Fixed:** Mission 4's recon burst only *listed* groups and roles; the original spec called for "group memberships," and the KQL you review it against filters on `/roleManagement`, a path the burst never once hit. It now also calls `/groups?$expand=members` and `/roleManagement/directory/roleAssignments`, and the KQL's `has_any` list gained `"/groups"` so the query still actually catches everything the burst generates.
- **Fixed:** both checkboxes (including the safety-acknowledgement gate) had no style, so WPF was rendering them with the default light/white system glyph — a jarring mismatch against the dark theme. Added a proper themed `DRCheckBox` style.
- **Improved:** the lab user's `usageLocation` was hardcoded to `"US"` inside Mission 2's code; it's now `$Global:DRUsageLocation` near the top of the script, so tenants outside the US can change one line instead of hunting through scenario logic.
- **Improved:** a one-line console note now explains that Connect will show *two* separate sign-in prompts (Graph, then Exchange Online) — easy to otherwise mistake for a hang.

**1.0.1** — Fix pass after re-auditing the initial build:
- **Fixed:** muting audio never actually stopped a `.wav` theme (the looping `SoundPlayer` reference was local, not global, so `Stop-DRThemeMusic` had nothing to stop). MP3 themes were unaffected.
- **Fixed:** Mission 5's file-creation loop had no per-item error handling — one transient failure aborted the whole mission, unlike the link-creation loop right next to it. Each file now fails independently, and the mission only aborts if *zero* files succeed.
- **Fixed:** dry-run mode was inconsistent — Mission 1 showed its full WHAT/WHY/WHERE narrative when previewed, but Missions 2–5 skipped it. All five now behave the same way.
- **Improved:** `Connect-DRTenant` now rolls back the Graph session if Exchange Online fails to connect, instead of leaving a half-connected state.
- **Improved:** `Install-Module` no longer risks silently hanging on a fresh machine behind an invisible "untrusted repository" prompt — NuGet provider and PSGallery trust are bootstrapped first.
- **Improved:** clearer error if the script is piped/pasted instead of run as a saved `.ps1` file; STA relaunch has a fallback if the host executable path can't be resolved.
- **Improved:** Engage All Modules now visually checks every mission card; unchecking the last selected card resets the KQL Inspector placeholder.

**1.0.0** — Initial release.

## Disclaimer

For authorized security training and detection-engineering use only, against tenants you own or are explicitly authorized to test. You are responsible for complying with your organization's policies and applicable law. Provided as-is, no warranty.
