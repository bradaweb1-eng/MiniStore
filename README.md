# MiniStore

MiniStore is an iOS sideloading app based on [SideStore](https://github.com/SideStore/SideStore). The first build phase gives MiniStore its own installation identity and keeps the existing SideStore features available while the build and installation are verified.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://makeapullrequest.com)
[![Build MiniStore IPA](https://github.com/bradaweb1-eng/MiniStore/actions/workflows/ministore.yml/badge.svg)](https://github.com/bradaweb1-eng/MiniStore/actions/workflows/ministore.yml)
[![Discord](https://img.shields.io/discord/949183273383395328?label=Discord)](https://dis.sidestore.io)

![Alt](https://repobeats.axiom.co/api/embed/3a329ce95955690b9a9366f8d5598626a847d96c.svg "Repobeats analytics image")

SideStore is an iOS application that allows you to sideload apps onto your iOS device with just your Apple ID. SideStore resigns apps with your personal development certificate, and then uses a [specially designed VPN](https://github.com/jkcoxson/em_proxy) in order to trick iOS into installing them. SideStore will periodically "refresh" your apps in the background, to keep their normal 7-day development period from expiring.

SideStore's goal is to provide an untethered sideloading experience. It's a community driven fork of [AltStore](https://github.com/rileytestut/AltStore), and has already implemented some of the community's most-requested features.

(Contributions are welcome! 🙂)

## Download and install with iLoader on Windows

1. Open a successful [Build MiniStore IPA run](https://github.com/bradaweb1-eng/MiniStore/actions/workflows/ministore.yml), download `MiniStore-ipa` under **Artifacts**, and extract the ZIP.
2. In PowerShell, run `Get-FileHash .\MiniStore.ipa -Algorithm SHA256`. Compare the hash to `MiniStore.ipa.sha256` before importing the IPA.
3. Connect and unlock the iPhone, confirm the trust prompt if iOS prompts you, and choose **Import IPA** in [iLoader](https://iloader.site/docs/). iLoader signs `MiniStore.ipa` for your Apple account and device. Complete any iOS Developer Mode or trust prompts before opening the app.

Generic iLoader installation leaves MiniStore's pairing and in-app certificate setup to the user. Export the device pairing record locally in iLoader and import it in MiniStore. The importer supports iLoader's combined `PairingFile.plist`. It selects Remote Pairing on iOS 26.4 and later when available, and otherwise uses a valid Lockdown record when both are available. A compatible explicit choice in Pairing File Management takes priority. Connect [LocalDevVPN](https://github.com/jkcoxson/LocalDevVPN) for on-device installations and refreshes. MiniStore's first sign-in may require setting up an available signing certificate or importing a certificate and private key you already own. Keep those files local and use the same Apple developer team across reinstalls.

The CI pairing test exercises the [iLoader v2.4.2 export format](https://github.com/nab138/iloader/blob/v2.4.2/src-tauri/src/pairing.rs#L317-L410) with synthetic values and the pinned Minimuxer parser. For an on-device check, import a freshly exported pairing file, connect LocalDevVPN, and confirm that pairing remains active after relaunch. On iOS 27.2.1, a combined record with automatic selection should show Remote Pairing.

## Reuse an iLoader signing certificate

For an existing iLoader installation on Windows, download `MiniStore-iLoader-Bridge-Windows` from **Build MiniStore iLoader Bridge** and `MiniStore-ipa` from **Build MiniStore IPA** in GitHub Actions. The bridge is an unofficial portable build based on [iLoader v2.4.2](https://github.com/nab138/iloader/tree/v2.4.2). It uses the current Windows user's existing iLoader storage. Close stock iLoader, then run the bridge on the same computer, sign in to the same Apple account and use **Import IPA** with `MiniStore.ipa` to install over the existing same-team MiniStore. The MiniStore signing path requires a matching existing certificate and key. It uses iLoader's encrypted SideStore handoff and stops if it cannot find a match. The public GitHub IPA does not contain signing identities.

If you already have an encrypted `.p12` containing the existing certificate and matching private key, select **Import .p12** when MiniStore asks to use an existing certificate. MiniStore checks the identity against the selected Apple developer team and stores the signing key in device-only Keychain storage. **Do It Later** leaves existing certificates registered. A `.cer` file contains the public certificate only.

## Apple sign-in recovery

MiniStore makes at most two Anisette provider attempts for a new sign-in. If cached provisioning for a v3 server is rejected, MiniStore can provision that server once again. It uses the provider's HTTPS v3 profile and stores provisioning data separately for each provider. The default remote fallback is SideStore (New). If you have selected another HTTPS v3 server, MiniStore respects that selection and your rotation settings.

Provisioning recovery happens before sending the password to Apple. If Apple returns 503 with on-device Anisette before asking for verification or account repair, one retry may use the configured HTTPS v3 fallback. Apple verification stays in the interactive sign-in flow. A valid session is stored in device-only Keychain storage and reused with its original provider and fresh Anisette data. Old token-only sessions are migrated when accessible. Checking a configuration on real Apple services and a physical iPhone remains part of acceptance.

## Build prerequisites and identity

- macOS with Xcode 27.2, Python 3, `ldid`, and `zip`. The iOS deployment target is 15.0.
- Start from a checkout with locked submodules using `git submodule update --init --recursive`. Select Xcode 27.2, then run `make build fakesign ipa` to produce `build/MiniStore.ipa` for iLoader signing. CI verifies the IPA and writes `MiniStore.ipa.sha256` alongside it.
- The release bundle ID is `com.bradaweb1.MiniStore`. The widget and SideBackup use `.AltWidget` and `.SideBackup` under the same base. The build's App Group is `group.com.bradaweb1.MiniStore`. iLoader uses a team-suffixed installed identifier and group. MiniStore uses the base ID to locate that group and to namespace its Keychain service. Existing SideStore app data stays in its own container.
- MiniStore deep links and the LocalDevVPN return use `ministore://`. The existing bundle-specific `sidestore-<bundle-id>` scheme format still supports the app and backup flows. The internal `SideStore` Xcode module and storyboard bindings are preserved.
- The workflow uses the checked-in SwiftPM lockfile and submodule revisions from the audited SideStore base. Build, packaging, and artifact verification failures fail the job. Keep Apple account credentials, signing keys, tokens, and pairing records out of commits and CI inputs.

## Project Overview

### SideStore
SideStore is a just regular, sandboxed iOS application. The AltStore app target contains the vast majority of SideStore's functionality, including all the logic for downloading and updating apps through SideStore. SideStore makes heavy use of standard iOS frameworks and technologies most iOS developers are familiar with.

### EM Proxy
[EM Proxy](https://github.com/jkcoxson/em_proxy) powers the defining feature of SideStore: untethered app installation. By leveraging a custom-built App Store app with additional entitlements ([LocalDevVPN](https://github.com/jkcoxson/LocalDevVPN)) to create the VPN tunnel for us, it allows SideStore to take advantage of [Jitterbug](https://github.com/osy/Jitterbug)'s loopback method without requiring a paid developer account.

### Minimuxer
[Minimuxer](https://github.com/jkcoxson/minimuxer) is a lockdown muxer that can run inside iOS’s sandbox. It replicates Apple’s usbmuxd protocol on macOS to “discover” devices to interface with LocalDevVPN on-device.

### Roxas
[Roxas](https://github.com/rileytestut/roxas) is Riley Testut's internal framework from AltStore used across many of their iOS projects, developed to simplify a variety of common tasks used in iOS development.

We're hoping to eventually eliminate our dependency on it, as it increases the amount of unnecessary Objective-C in the project.

## Contributing/Compilation Instructions

Please see [CONTRIBUTING.md](./CONTRIBUTING.md)

## Licensing

This project is licensed under the **AGPLv3 license**.
