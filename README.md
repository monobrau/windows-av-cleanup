# Windows AV Cleanup

PowerShell utility for detecting and removing legacy antivirus agents from Windows endpoints in an
MSP environment. Starts with **Cylance** (PROTECT / OPTICS) and **Webroot SecureAnywhere** (also
branded OpenText Core Endpoint Protection).

Works from:

1. **Local / elevated PowerShell**
2. **ScreenConnect command console** (`#!ps`)
3. **ScreenConnect Backstage** PowerShell running as **NT AUTHORITY\SYSTEM**

## What it does

For each selected vendor:

1. **Detect** services, uninstall entries, processes, scheduled tasks, drivers, folders, Run keys, and registry hives
2. **Attempt vendor silent uninstall** when present (MSI / setup EXE for Cylance; `WRSA.exe` for Webroot)
3. **Sweep residuals** — stop processes, delete services, remove drivers/files/folders, and clean registry

**Dry-run by default** — reports findings without changing anything until `-Delete` is used.

Runtime notes for MSP hosts:

- No prompts, no UI, TLS 1.2 enabled inside the script
- Treats **SYSTEM** as elevated (Backstage)
- Scans **HKU** user Run keys (not only HKCU), so SYSTEM sessions still clean per-user startup entries
- Uses `return` instead of `exit` so Backstage / `#!ps` shells are not closed
- Prints `ExitCode: 0` or `ExitCode: 2` at the end for RMM parsing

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
- Must run **elevated** for `-Delete` (Administrator shell, elevated SC session, or Backstage as SYSTEM)
- Outbound HTTPS to `raw.githubusercontent.com` when downloading from GitHub
- Prefer deactivating/removing the device in the vendor console first when possible

Replace `monobrau/windows-av-cleanup` if you fork. Cache-buster `?v=1.1.0` avoids stale GitHub CDN copies.

---

## 1) Local PowerShell

```powershell
cd c:\git\windows-av-cleanup

# Dry-run
.\Remove-Antivirus.ps1

# Remove both (must be elevated)
.\Remove-Antivirus.ps1 -Delete -Force

# One vendor
.\Remove-Antivirus.ps1 -Delete -Vendor Cylance -CylancePassword 'password'
.\Remove-Antivirus.ps1 -Delete -Vendor Webroot -Force
```

Or download-and-run without cloning:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
$url = 'https://raw.githubusercontent.com/monobrau/windows-av-cleanup/main/Remove-Antivirus.ps1?v=1.1.0'
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script)) -Delete -Force
```

---

## 2) ScreenConnect command console (`#!ps`)

The SC command tab runs in `cmd` by default with a short timeout. Use hashbang modifiers.
Use `ScriptBlock` invocation so `-Delete` binds correctly.

### Dry-run

```powershell
#!ps
#timeout=300000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.1.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script))
```

### Remove both

```powershell
#!ps
#timeout=300000
#maxlength=200000
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.1.0"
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
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.1.0"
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
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.1.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script)) -Delete -Vendor Webroot -Force
```

### Windows fallback (if `#!ps` fails)

```text
#!cmd
#timeout=300000
#maxlength=200000
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $url = 'https://raw.githubusercontent.com/monobrau/windows-av-cleanup/main/Remove-Antivirus.ps1?v=1.1.0'; $script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content; & ([ScriptBlock]::Create($script)) -Delete -Force }"
```

---

## 3) ScreenConnect Backstage (SYSTEM)

Backstage PowerShell usually runs as **NT AUTHORITY\SYSTEM** (already elevated). There is no `#!ps`
timeout header — paste the block below into the Backstage PowerShell terminal.

Do **not** use `iex`/`Invoke-Expression` with trailing parameters; use `ScriptBlock` so `-Delete` binds.
The script intentionally avoids `exit` so your Backstage shell stays open.

### Dry-run (Backstage)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.1.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script))
```

### Remove both (Backstage SYSTEM)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
$repo = 'monobrau/windows-av-cleanup'
$url = "https://raw.githubusercontent.com/$repo/main/Remove-Antivirus.ps1?v=1.1.0"
$script = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
& ([ScriptBlock]::Create($script)) -Delete -Force
```

Confirm the banner shows:

```text
=== Windows AV Cleanup v1.1.0 ===
...
Account: NT AUTHORITY\SYSTEM
SYSTEM context: True
Elevated: True
Invoke mode: ScriptBlock
```

---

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

Printed as `ExitCode: N` (the process itself is not terminated, so Backstage stays alive):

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

- **Command times out in SC command console:** Increase `#timeout=` (milliseconds). AV uninstalls can take several minutes. Prefer Backstage for long removals.
- **Actions report FAILED / not elevated:** Use an elevated session, or Backstage (SYSTEM). Interactive SC sessions as the logged-in user are often not elevated.
- **Backstage shell closed unexpectedly:** Use the `ScriptBlock` runner above (this script does not call `exit`). Avoid wrapping with `powershell.exe -Command ...; exit`.
- **Cylance still locked:** Reboot after self-protection disable, then `-Delete -Force` again. Supply `-CylancePassword` if the tenant uses uninstall passwords.
- **Webroot captcha / UI:** Prefer keycode-based silent uninstall. If blocked, deactivate in the Webroot/OpenText console, force a poll, then re-run residual cleanup (`-SkipUninstaller -Delete -Force`).
- **Services “marked for deletion”:** Reboot, then re-run to finish registry/file sweep.
- **TLS / download errors:** Ensure the endpoint can reach `raw.githubusercontent.com`; the runners set TLS 1.2 explicitly.

## Extending

Additional vendors can be added as new regions in `Remove-Antivirus.ps1` following the same detect → uninstall → residual pattern used for Cylance and Webroot.

## License

MIT — see [LICENSE](LICENSE).
