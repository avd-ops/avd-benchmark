# Azure/FederalAVD Offline Bundle & Lab Staging

> **Non-production labs only.** Do not install or run `avd-benchmark` on production session hosts or bake it into golden production images. Always run `-Action Uninstall` when a benchmark batch finishes.

This directory packages `avd-benchmark` as a self-contained, SHA-256-verified offline bundle aligned with `Azure/FederalAVD` across all four clouds (`commercial`, `usgov`, `ussec`, `usnat`), with zero runtime dependency on external repositories (`avd-ops` Decision 0052).

## Build the air-gapped staging bundle

```powershell
pwsh -NoLogo -File ./packaging/federalavd/New-AvdBenchmarkOfflineBundle.ps1 -OutputPath ./out/federalavd-bundle
```

Pass `-AdditionalBinaryPaths <path1>,<path2>` to include operator-verified, pre-staged binaries (such as pinned `diskspd.exe`, `AvdBenchmark.RpaWorker.exe`, and `AvdBenchmark.FixtureApp.exe`). Every file is hashed into `manifest.sha256.json` and validated by `Test-AvdV2ManifestProvenance`.

## Standard Host Pool / Image Validation lab

1. Copy the generated folder into your git-ignored FederalAVD `customer/artifacts/AvdBenchmarkGuest/` directory and package it per FederalAVD artifact guidance.
2. During lab deployment or Image Validation, run:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-AvdBenchmarkGuest.ps1 -Action Install
   ```
3. Verify hashes before running any workload:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-AvdBenchmarkGuest.ps1 -Action Verify
   ```
4. Remove the transient footprint after the batch:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-AvdBenchmarkGuest.ps1 -Action Uninstall
   ```

## Automated Host Pool lab (Azure Commercial only)

Automated host pools own the VM lifecycle and prohibit out-of-band VM mutations or non-policy Run Commands. Publish the bundle as an immutable Compute Gallery VM Application using the snippet in [`vmApplication.example.json`](vmApplication.example.json) and FederalAVD's `Publish-VMApplications.ps1`.

## Air-gapped transfer (Secret / Top Secret)

1. Build the bundle on a connected workstation and zip the output folder.
2. Transfer the archive and its SHA-256 checksum through your approved low-to-high process.
3. Verify checksums inside the isolated environment and run `Install-AvdBenchmarkGuest.ps1 -Action Verify`.
