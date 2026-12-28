# Changelog

All notable changes, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This repository follows the [avd-ops platform release standard](https://avd-ops.dev/docs/decisions/0029-platform-release-standard.html) (monthly release train on Patch Tuesday + 7 days).

## Unreleased

## [0.3.0] - 2026-12-28

### Added

- `release.yml` RPA release bundle build (`build-rpa-release`), checkout-free verification (`verify-rpa-release`), and provenance-attested release asset publishing (`avd-benchmark-rpa-net48.zip`) via `avd-ops/avd-ops/.github/workflows/reusable-release.yml`.
- NuGet lockfiles (`packages.lock.json`) and `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>` for `AvdBenchmark.FixtureApp` and `AvdBenchmark.DriverCapture`, with locked restore mode (`-p:RestoreLockedMode=true`) enforced in `build-rpa-worker.yml`.
- Commercial Automated Host Pool VM Application packaging (`New-AvdAutomatedPoolVmApp.ps1`) emitting `vmApplications.manifest.json` aligned with `Azure/FederalAVD` `Publish-VMApplications.ps1`, `sessionHostVmApplications.snippet.json` (strict SemVer), and updated `sessionHostConfiguration.json` / `vmApplication.json` / `vmApplication.example.json`.
- Live Azure runner handlers (`AvdBenchmarkAzureHandlers.psm1`), `-UseLiveAzureHandlers` opt-in across detached/batch orchestration, and Layer 3 anti-weaponization / keep-copy hardening.

### Changed

- `Enroll-AvdAutomatedHostMtls.ps1`: split into explicit `Enroll` (mandatory `-KeyVaultName`) and `Purge` (`-Purge` switch) parameter sets, and normalized omitted `$HostId` from `$env:COMPUTERNAME`.
- `Install-AvdBenchmarkGuest.ps1`: `-Action Uninstall` validates `sut.cng.json` and `sut-enrollment.json` reparse-safely, purges the CNG machine key (failing closed if malformed or persistent), and switches working directory to `$env:TEMP` before removing `$InstallRoot`.
- Standardized release workflow (`.github/workflows/release.yml`) calling `avd-ops/avd-ops/.github/workflows/reusable-release.yml`.
