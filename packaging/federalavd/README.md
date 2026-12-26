# Azure/FederalAVD Offline Bundle & Lab Staging

> **Non-production labs only.** Do not install or run `avd-benchmark` on production session hosts or bake it into golden production images. Always run `-Action Uninstall` (or remove/recycle the Automated Host Pool VM Application version) when a benchmark batch finishes.

This directory packages `avd-benchmark` as a self-contained, SHA-256-verified offline bundle aligned with `Azure/FederalAVD` across all four clouds (`commercial`, `usgov`, `ussec`, `usnat`), with zero runtime dependency on external repositories (`avd-ops` Decision 0052).

## Build the air-gapped staging bundle

```powershell
pwsh -NoLogo -File ./packaging/federalavd/New-AvdBenchmarkOfflineBundle.ps1 -OutputPath ./out/federalavd-bundle
```

Pass `-AdditionalBinaryPaths <path1>,<path2>` to include operator-verified, pre-staged binaries (such as pinned `diskspd.exe`, `AvdBenchmark.RpaWorker.exe`, and `AvdBenchmark.FixtureApp.exe`). Every file (including `Install-AvdBenchmarkGuest.ps1` and `Enroll-AvdAutomatedHostMtls.ps1`) is hashed into `manifest.sha256.json` and validated by `Test-AvdV2ManifestProvenance`.

## Standard Host Pool / Image Validation lab

1. Copy the generated folder into your git-ignored FederalAVD `customer/artifacts/AvdBenchmarkGuest/` directory and package it per FederalAVD artifact guidance.
2. During lab deployment or Image Validation, run:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-AvdBenchmarkGuest.ps1 -Action Install
   ```
   This verifies `manifest.sha256.json`, rejects any reparse points in the path chain, creates `%ProgramData%\AvdBenchmark\Secrets` and `%SystemDrive%\AvdBmTmp` with `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` `FullControl` only, and installs `%ProgramFiles%\AvdBenchmark`.
3. Verify hashes before running any workload:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-AvdBenchmarkGuest.ps1 -Action Verify
   ```
4. Remove the transient footprint (including `%ProgramData%\AvdBenchmark\Secrets`, `%SystemDrive%\AvdBmTmp`, `%ProgramFiles%\AvdBenchmark`, and per-user `AvdBenchmarkTwin`) after the batch:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File Install-AvdBenchmarkGuest.ps1 -Action Uninstall
   ```

## Automated Host Pool lab (Azure Commercial only)

Automated host pools own the VM lifecycle and prohibit out-of-band VM mutations or non-policy Run Commands (`allowRunCommand = false`, zero baked-in secrets).

1. Build the versioned Azure Compute Gallery VM Application package and `sessionHostConfiguration.json` snippet:
   ```powershell
   pwsh -NoLogo -File ./packaging/federalavd/New-AvdAutomatedPoolVmApp.ps1 -OutputPath ./out/automated-vmapp -Cloud commercial -BatchId b20261226-0900 -KeyVaultName kv-avdbm-batch
   ```
   `New-AvdAutomatedPoolVmApp.ps1` fails closed on non-commercial clouds (`usgov`, `ussec`, `usnat`), blocks any private key or secret material from entering the archive, verifies `manifest.sha256.json` provenance before zipping `AvdBenchmarkGuest.zip`, and writes `vmApplication.json` and `sessionHostConfiguration.json`.
2. During guest staging inside the VM Application install command, `Enroll-AvdAutomatedHostMtls.ps1` generates a local RSA-2048 private key inside `%ProgramData%\AvdBenchmark\Secrets` (`SYSTEM` and `Administrators` ACL only), builds a PKCS#10 CSR with the `sut` role EKU (`1.3.6.1.4.1.61111.1.2`) and SANs, acquires a Managed Identity token from IMDS, and enrolls over the batch Key Vault Private Endpoint with zero Run Command arguments or baked-in secrets.
3. Publish the bundle using [`vmApplication.example.json`](vmApplication.example.json) and FederalAVD's `Publish-VMApplications.ps1`. Any `sessionHostConfigurations` `customConfigurationScriptUrl` or `imageInfo` settings remain marked `[verify in cloud]` until validated by a live Commercial automated-pool acceptance run.

## Air-gapped transfer (Secret / Top Secret)

1. Build the bundle on a connected workstation and zip the output folder.
2. Transfer the archive and its SHA-256 checksum through your approved low-to-high process.
3. Verify checksums inside the isolated environment and run `Install-AvdBenchmarkGuest.ps1 -Action Verify`.
