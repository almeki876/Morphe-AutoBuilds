# Morphe AutoBuilds

English | [日本語](README.ja.md)

[![Build Status](https://img.shields.io/github/actions/workflow/status/almeki876/Morphe-AutoBuilds/build.yml?label=build)](https://github.com/almeki876/Morphe-AutoBuilds/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/almeki876/Morphe-AutoBuilds?label=latest%20release)](https://github.com/almeki876/Morphe-AutoBuilds/releases/latest)

Morphe AutoBuilds automatically builds Android APKs with community-made patches and publishes the results through GitHub Releases.

> [!IMPORTANT]
> This repository and its APKs are not official releases from the original app developers, Google, ReVanced, Morphe, or individual patch authors. Use them at your own discretion.

## Download APKs

Choose the option that best fits how you update apps:

- **[Latest Release](https://github.com/almeki876/Morphe-AutoBuilds/releases/latest)** — APKs produced by the latest release run
- **[Direct APK links](./Morphe-AutoBuilds-Direct-Download.md)** ([日本語](./Morphe-AutoBuilds-Direct-Download.ja.md)) — the newest known APK for each app, grouped by patch source, app, and architecture
- **[Obtainium / ObtainX links](./Morphe-AutoBuilds-Obtainium.md)** ([日本語ガイド](./Morphe-AutoBuilds-Obtainium.ja.md)) — links for registering supported app/source combinations in an update manager
- **[Obtainium bulk import](./obtainium-apps.json)** — one file that registers every combination at once in Obtainium or ObtainX; per-source files are in [obtainium/](./obtainium/)
- **[Per-app status](./Morphe-AutoBuilds-App-Status.md)** ([日本語](./Morphe-AutoBuilds-App-Status.ja.md)) — last built version and last successful release for every app/source combination

The direct-download list keeps the newest known APK for every app, even when it comes from an older release. The Obtainium list covers every registered combination.

## Which architecture should I use?

- `arm64-v8a` — most modern Android phones and tablets
- `armeabi-v7a` — some older 32-bit ARM devices
- `x86_64` / `x86` — compatible emulators or devices
- `universal` — includes support for multiple architectures

If you are unsure, use `arm64-v8a` when available, otherwise use `universal`.

## Patch sources

The same app may be available from more than one patch source, such as Morphe, Anddea, or rushiranpise. Features and behavior can differ between sources.

See the [Direct APK links](./Morphe-AutoBuilds-Direct-Download.md) for the combinations that are currently distributed.

## Safety

Before release, the project checks the **unmodified base APK** of every included app with VirusTotal. An app whose base APK cannot be scanned conclusively, or whose base APK returns a malicious or otherwise non-passing verdict, is withheld. Per-app verdicts are listed in each release's notes.

The **patched APKs are not re-inspected** with VirusTotal. Patching re-signs the APK, and the changed signature triggers generic repack/PUP detections from some engines even when the base APK is clean and the patch itself is unchanged, so a final-APK scan measures the re-signing rather than the app. Inclusion in a release therefore means the base APK passed VirusTotal inspection; it does not mean the patched APK was scanned.

One detection shape on a base APK is treated as a false positive, but only after a detailed inspection: a sole generic `PUP/*` detection from a low-confidence engine (AhnLab-V3, MaxSecure, or Gridinsoft) while other engines report clean. Before such an app may ship, the gate checks that no other engine corroborates the detection, that enough engines completed, and that the detection is the generic PUP shape. The inspection evidence is recorded for the run. Apps that pass are published and marked `clean-tolerated`, not `clean`; apps that fail any check are withheld.

VirusTotal and automated validation cannot guarantee absolute safety. Review release information and perform your own verification when appropriate.

Patched APKs are signed differently from official releases. As a result, an APK from this repository may not install directly over an existing copy signed by the original developer or another distributor.

## Updates

Patch sources and target apps are checked every two days (around 12:17 JST). Only affected combinations are rebuilt when possible.

To be notified of new versions, register your apps in Obtainium or ObtainX using the links above — that is the recommended update path. On GitHub, you can also choose **Watch → Custom → Releases**, or subscribe to the [release feed](https://github.com/almeki876/Morphe-AutoBuilds/releases.atom).

Releases are per build run, so the latest release does not contain every app. For a specific app, check its entry in the direct-download list instead.

If some apps fail while others complete successfully, the successfully built and verified APKs may still be published. Per-app failures are reported through GitHub Actions and Issues.

## Report a problem

Open **Issues → New issue** and choose the form that matches the problem: build/download, installation/runtime, Actions/Release, another problem, or a feature/app request.

Include the affected app, patch source, release, and what happened when you know them.

## Development and self-hosting

Repository setup, Secrets, Google Play, Tailscale, VirusTotal, provider configuration, workflow operation, and maintainer guidance are documented in **[SETUP.md](./SETUP.md)** ([日本語](./SETUP.ja.md)).

README files are intentionally user-facing; implementation and operations documentation belongs in SETUP.

Contributions and pull requests are welcome. See the [Contributing guide](./CONTRIBUTING.md) ([日本語](./CONTRIBUTING.ja.md)) for setup, tests, and contribution expectations.

## License

See [LICENSE](./LICENSE) for repository code licensing. Rights to original apps, patches, icons, and other third-party assets remain with their respective owners.
