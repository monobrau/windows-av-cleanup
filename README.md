# Windows AV Cleanup

PowerShell utility for detecting and removing legacy antivirus agents from Windows endpoints in an
MSP environment. Starts with **Cylance** (PROTECT / OPTICS) and **Webroot SecureAnywhere** (also
branded OpenText Core Endpoint Protection). Designed to run from the **ConnectWise Control
(ScreenConnect) command console** by pulling the script directly from GitHub.

## What it does

For each selected vendor:

1. **Detect** services, uninstall entries, processes, scheduled tasks, drivers, folders, Run keys, and registry hives
2. **Attempt vendor silent uninstall** when present (MSI / setup EXE for Cylance; `WRSA.exe` for Webroot)
3. **Sweep residuals** — stop processes, delete services, remove drivers/files/folders, and clean registry

**Dry-run by default** — reports findings without changing anything until `-Delete` is used.

### Cylance

- Lowers self-protection (`SelfProtectionLevel=1`, removes `LastStateRestorePoint`) so stop/uninstall can succeed
- Runs MSI / Package Cache uninstallers (`/qn /norestart`); optional `-CylancePassword`
- Removes `CylanceSvc`, `CyOptics`, `CyProtectDrv`, `CyOpticsDrv`, `CyDevFlt*` services
- Cleans `Program Files\Cylance`, `ProgramData\Cylance`, LocalAppData leftovers, driver `.sys` files, and `HKLM\SOFTWARE\Cylance`

### Webroot

- Auto-discovers the machine's own keycode from local `WR*` registry hives (or use `-WebrootKeyCode`)
- Tries `WRSA.exe -uninstall -silent` (with keycode variants), then residual cleanup
- Removes `WRSVC`, `WRCoreService`, `WRkrn`, `WRBoot`, `wrUrlFlt`, `WRSkyClient`
- Cleans `Program Files*\Webroot`, `ProgramData\WRData`, `ProgramData\WRCore`, and `HKLM\SOFTWARE\WR*`

## Requirements

- **Windows endpoints only** (PowerShell 5.1+)
- Must run **elevated (as Administrator)** for `-Delete`
- Outbound HTTPS to `raw.githubusercontent.com` when using the ScreenConnect one-liner
- Prefer deactivating/removing the device in the vendor console first when possible; this script is for endpoint cleanup and migrations when console uninstall is unavailable or incomplete

## ScreenConnect command console (Windows)

The SC command tab runs in `cmd` by default with a 10-second timeout. Use hashbang modifiers so
PowerShell runs with enough time and output space.

Replace `monobrau/windows-av-cleanup` if you fork or rename the repository.

Use `ScriptBlock` invocation so parameters bind correctly. Add a cache-buster query string so endpoints
do not run a stale cached copy from GitHub CDN.

### Dry-run both vendors (recommended first)

```powershell
#!ps
#timeout=300000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.0.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script))
```

### Remove both (Cylance + Webroot)

```powershell
#!ps
#timeout=300000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.0.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script)) -Delete -Force
```

### Cylance only (with uninstall password)

```powershell
#!ps
#timeout=300000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.0.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script)) -Delete -Vendor Cylance -CylancePassword 'YOUR_PASSWORD' -Force
```

### Webroot only

```powershell
#!ps
#timeout=300000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.0.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script)) -Delete -Vendor Webroot -Force
```

### Windows fallback (if `#!ps` fails)

```text
#!cmd
#timeout=300000
#maxlength=200000
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $url = 'https://raw.githubusercontent.com/monobrau/windows-av-cleanup/main/Remove-Antivirus.ps1?v=1.0.0'; $script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content; & ([ScriptBlock]::Create($script)) -Delete -Force }"
```

Output should begin with `=== Windows AV Cleanup v1.0.0 ===`.

## Local usage

```powershell
# Report only (both vendors)
.\Remove-Antivirus.ps1

# Remove both (elevated)
.\Remove-Antivirus.ps1 -Delete -Force

# One vendor
.\Remove-Antivirus.ps1 -Delete -Vendor Cylance -CylancePassword 'password'
.\Remove-Antivirus.ps1 -Delete -Vendor Webroot
.\Remove-Antivirus.ps1 -Delete -Vendor Webroot -WebrootKeyCode 'AAAA-BBBB-CCCC-DDDD-EEEE'

# Residual sweep only (skip vendor uninstaller)
.\Remove-Antivirus.ps1 -Delete -SkipUninstaller -Force
```

## Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `-Delete` | off | Perform removals instead of dry-run |
| `-Vendor` | `All` | `All`, `Cylance`, or `Webroot` |
| `-SkipUninstaller` | off | Skip vendor uninstallers; residual cleanup only |
| `-CylancePassword` | none | Passed to MSI as `UNINSTALL_PASSWORD` when set |
| `-WebrootKeyCode` | auto | Override keycode discovery |
| `-Force` | off | Continue residual cleanup after uninstaller failures |

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success (or dry-run completed) |
| `2` | One or more delete actions failed (reboot / re-run often clears locked drivers) |

## Safety notes

- Targets only Cylance / Webroot naming and known artifact paths — does not remove other AV/EDR products
- Self-protecting agents may block file/service deletion until after a reboot; re-run with `-Delete -Force` after reboot if remnants remain
- Removing AV without a replacement EDR leaves the endpoint unprotected — coordinate cutovers in your RMM/migration runbook
- Console-side deactivation (Cylance zone / Webroot entity) is still recommended so the tenant inventory stays accurate

## Troubleshooting

- **Command times out in SC:** Increase `#timeout=` (milliseconds). AV uninstalls can take several minutes.
- **Actions report FAILED:** Confirm the session is elevated. ScreenConnect sessions running as the logged-in user are not elevated by default.
- **Cylance still locked:** Re-run dry-run to confirm `SelfProtection` disable was applied, reboot, then `-Delete -Force` again. Supply `-CylancePassword` if the tenant uses uninstall passwords.
- **Webroot captcha / UI:** Prefer keycode-based silent uninstall (`-WebrootKeyCode` or auto-discovery). If the agent still blocks, deactivate in the Webroot/OpenText console, force a poll, then re-run residual cleanup.
- **Services “marked for deletion”:** Reboot, then re-run to finish registry/file sweep.
- **TLS errors:** The SC one-liner sets TLS 1.2 explicitly; ensure the endpoint can reach GitHub.

## Extending

Additional vendors can be added as new regions in `Remove-Antivirus.ps1` following the same detect → uninstall → residual pattern used for Cylance and Webroot.

## License

MIT — see [LICENSE](LICENSE).
