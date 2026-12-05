# WSL ⇄ VirtualBox hypervisor switch

A small PowerShell tool for Windows 10/11 machines that use both **WSL2** and **Oracle VirtualBox**.

## The problem

WSL2 runs on the Windows hypervisor (Hyper-V / Virtual Machine Platform). While that hypervisor is running:

- VirtualBox runs very slowly (green **turtle** icon in the VM window), or refuses to start VMs with errors such as `VERR_VMX_NO_VMX`, `VERR_NEM_*` or `AMD-V is being used by another hypervisor`.

When the hypervisor is off:

- WSL2 fails with `0x80370102 – The virtual machine could not be started because a required feature is not installed`.

Only one of them can have the CPU's virtualization at a time. This tool switches between the two with one command and a reboot.

| Mode | What it does | Works | Doesn't work |
|---|---|---|---|
| **WSL mode** | `bcdedit /set hypervisorlaunchtype auto` | WSL2, Docker Desktop, Hyper-V, Windows Sandbox | VirtualBox at full speed |
| **VirtualBox mode** | `bcdedit /set hypervisorlaunchtype off` | VirtualBox at full speed | WSL2 and everything above |

Your WSL distros, VirtualBox VMs and installed Windows features are **not** removed or changed. Only the boot setting is switched.

## Usage

Double-click **`Switch-Hypervisor.cmd`** and accept the administrator prompt. A menu appears:

```
1) Show status / diagnose
2) Switch to WSL mode        (hypervisor ON)
3) Switch to VirtualBox mode (hypervisor OFF)
4) Open backup/log folder
5) Reboot now
Q) Quit
```

Or run it from PowerShell:

```powershell
.\Switch-Hypervisor.ps1                           # interactive menu
.\Switch-Hypervisor.ps1 -Mode Status              # read-only diagnosis
.\Switch-Hypervisor.ps1 -Mode VirtualBox -Reboot  # switch and reboot right away
.\Switch-Hypervisor.ps1 -Mode WSL -NoPrompt       # switch, ask nothing, don't reboot
```

If PowerShell blocks the script (execution policy), use the `.cmd` launcher, or run
`powershell -ExecutionPolicy Bypass -File .\Switch-Hypervisor.ps1`.

### Security Recommendations

- Keep the installed copy somewhere only admins can write to
- Be sure the backup file you load is the right one

## What "Show status" checks

- The boot setting (`hypervisorlaunchtype`) and whether the hypervisor is **actually** running now (they differ until you reboot).
- Whether CPU virtualization (VT-x / AMD-V) is enabled in BIOS/UEFI.
- Windows features: WSL, Virtual Machine Platform, Hyper-V, Windows Hypervisor Platform, Windows Sandbox.
- **Memory Integrity** and **Credential Guard**: these keep the hypervisor running even in VirtualBox mode.
- Installed VirtualBox version and your WSL distros (`wsl -l -v`).

Switching to WSL mode also offers to enable *Virtual Machine Platform* / *Windows Subsystem for Linux* if they are off. Switching to VirtualBox mode runs `wsl --shutdown` first.

## Safety

- Before every change the boot configuration is exported to `%ProgramData%\HypervisorSwitcher\bcd-backup-<date>.bak`. Restore it with `bcdedit /import "<file>"` from an administrator prompt.
- Every action is logged in `%ProgramData%\HypervisorSwitcher\HypervisorSwitcher.log`.
- Nothing is changed by `-Mode Status`.
- The script never turns off Memory Integrity or other security features by itself; it tells you where to do it.

### Backup folder protection

Any user can create folders under `C:\ProgramData`. If another, non-admin user created `HypervisorSwitcher` there first, they would own it. They could then replace a BCD backup (which you might later restore as administrator), or turn the folder or the log file into a link so that this elevated script writes somewhere else. To prevent this, the script checks the folder each time it runs, before writing anything to it:

- **Created locked.** A new folder is created already restricted to **Administrators** and **SYSTEM** only, with no permissions inherited from `C:\ProgramData`. Other users can't read or write it.
- **Owner checked.** An existing folder must be owned by Administrators, SYSTEM, TrustedInstaller or the administrator running the script. Folders made by older versions of this script pass this check and get the locked permissions applied automatically.
- **No links.** The folder, and anything inside it, must not be a junction or symbolic link.
- **Contents checked.** The folder may only contain files with a trusted owner, and no sub-folders.

If any check fails, the script shows which item is wrong. Logging, backups and switching are then disabled, so the boot configuration is never changed without a trusted backup. *Show status* still works. Check the item named in the message, delete it (or the whole `%ProgramData%\HypervisorSwitcher` folder), and run the script again.

## Troubleshooting

| Symptom | Fix |
|---|---|
| VirtualBox still shows the turtle after switching to VirtualBox mode | Reboot (a *full* restart, not shutdown + Fast Startup). Run *Show status*: if Memory Integrity or Credential Guard is on, turn it off in **Windows Security → Device security → Core isolation details**, then reboot. |
| WSL says `0x80370102` in WSL mode | Run *Show status*. Make sure Virtual Machine Platform is *Enabled* and CPU virtualization is enabled in BIOS/UEFI. |
| "CPU virtualization in BIOS/UEFI: DISABLED" | Enter your BIOS/UEFI setup and enable Intel VT-x / Intel Virtualization Technology or AMD SVM / AMD-V. |
| Boot setting and "running now" disagree | A reboot is pending. |

## Requirements

- Windows 10 or 11 (Home, Pro or Enterprise)
- Administrator rights
- Windows PowerShell 5.1 (built in) or PowerShell 7

## Disclaimer

Use at your own risk: this changes your boot configuration.
