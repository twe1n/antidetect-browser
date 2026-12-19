# Rustyfox Anty

Rustyfox Anty is a desktop browser-profile manager with deterministic fingerprints. Each profile runs a real, unmodified Chrome (or Chrome for Testing) with its own user-data directory and proxy, and only the surfaces JavaScript can read are overridden: timezone, user agent and UA-CH, screen, WebGL, canvas, audio, fonts and WebRTC.

A profile is seeded from its name, so it always looks like the same device across launches: hardware, locale and noise stay consistent. Values can be pinned by hand or left on Auto. Profiles are managed alongside proxies with exit checks, a launch scheduler and an activity log.

The app is written in Rust with a Tauri UI and also ships a CLI and local HTTP API. Secrets and profile data are encrypted on disk; backups are plain JSON.

![Rustyfox Anty — profiles](docs/screenshots/profiles-dark.png)

![Rustyfox Anty — light theme](docs/screenshots/profiles-light.png)

![Profile fingerprint overrides](docs/screenshots/fingerprint-dark.png)

![New profile](docs/screenshots/new-profile-dark.png)

![Proxies](docs/screenshots/proxies-dark.png)

![Collapsed sidebar](docs/screenshots/sidebar-collapsed.png)

Built for privacy testing, QA and running multiple accounts in permitted environments. You are responsible for how you use it.
