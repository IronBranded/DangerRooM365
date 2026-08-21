# Assets

This folder is intentionally empty. No audio is bundled with DangerRoom365.

Drop your own **legally obtained** audio files here to enable sound:

| File | Purpose |
|---|---|
| `xmen97_theme.mp3` or `xmen97_theme.wav` | Looping startup theme (mp3 preferred; the player loops it automatically) |
| `sfx_scan.wav` | Tactical scan chime — plays when a mission launches |
| `sfx_complete.wav` | Victory chime — plays when a mission sequence finishes |
| `sfx_hazard.wav` | Warning tone — plays when the Purge confirmation modal opens |

If a file is missing, DangerRoom365 automatically falls back to a native Windows system sound (`[System.Media.SystemSounds]`) — the app never fails to launch because audio is absent.
