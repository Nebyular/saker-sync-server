# Saker Sync Server on Windows

`saker-sync.exe` runs as a Windows service on Windows 10 or 11 and Windows Server, on
x64 (`saker-sync-windows-amd64.exe`) and ARM64 (`saker-sync-windows-arm64.exe`). Rename
the file to `saker-sync.exe`.

The program isn't code-signed yet, so Windows SmartScreen may say it "protected your PC". Check that the file's SHA-256
matches `SHA256SUMS` on the release page (`certutil -hashfile saker-sync.exe SHA256`), then choose More info › Run
anyway.

## Install

From an **administrator** Command Prompt or PowerShell, in the folder with the program:

```powershell
.\saker-sync.exe install            # or: powershell -ExecutionPolicy Bypass -File install.ps1
```

Options: `--port 8443`, `--data C:\ProgramData\SakerSync`,
`--firewall-profile private,domain` (or `any`), `--no-browser`, `--take-over`.

What `install` does:

1. Copies the program to `C:\Program Files\Saker Sync\saker-sync.exe`, which only
   administrators can change, so the service never runs a file a user could replace.
2. Creates the data folder (default `C:\ProgramData\SakerSync`), then writes the port into
   `config.json`. The folder is owned by Administrators, and only SYSTEM, Administrators and
   `NT SERVICE\SakerSync` can use it. These permissions are set in the same step that creates
   the folder, before anything is written into it. If the folder already exists, see
   [below](#if-the-data-folder-already-exists).
3. Registers the service **SakerSync** (“Saker Sync Server”): automatic (delayed) start,
   restart on failure, running as the virtual account `NT SERVICE\SakerSync`, which has no
   password and no rights beyond what is granted to it.
4. Adds the inbound firewall rule “Saker Sync Server” for the TCP port and the program only,
   on private and domain networks by default.
5. Starts the service, prints the **setup code** and the certificate's fingerprint from its log, and opens
   `https://localhost:8443/admin/setup` in your browser. Your browser warns about the
   self-signed certificate the first time: view it, check that its SHA-256 fingerprint is the
   printed one, and continue to the page.

### If the data folder already exists

Any user can create folders in ProgramData, so someone could have prepared this one to keep a
way in. Install accepts an existing folder only if nothing in it is a link or belongs to someone
else. The folder and its files then get the permissions above.

If the folder has another owner or gives anyone else access, install stops. Check the folder,
then delete it or install again with `--take-over`, which:

1. Moves the folder aside to `SakerSync.untrusted-<date>-<time>`. If a program has something in
   it open, this fails: nothing is changed, and install keeps refusing the folder.
2. Takes ownership of the moved folder and everything in it, and limits them to SYSTEM and
   Administrators. It never follows links. If it finds a symbolic link, a junction or a file with
   several hard links, it stops and leaves the data path empty for the next install.
3. Creates a new, empty data folder.

Nothing in the old folder is used, because its server secret, certificate key, configuration or
database could have been planted. If you know the folder is genuine, stop the service and copy
its contents back yourself.

With `--data`, install also refuses a place inside a folder that other users can change. If
parent folders are missing, it creates them for administrators only.

## Logs

`C:\ProgramData\SakerSync\logs\saker-sync.log` (rotated at 10 MiB, three kept). A new
setup code is printed there each time the service starts, until setup is done. Reading it
needs an administrator.

## Manage

```powershell
sc.exe query SakerSync
sc.exe stop SakerSync ; sc.exe start SakerSync
& "C:\Program Files\Saker Sync\saker-sync.exe" users list
& "C:\Program Files\Saker Sync\saker-sync.exe" invite create --note "Mum's laptop"
```

Admin commands work while the service runs (from an administrator prompt, because of the
data folder's permissions). `restore` needs the service stopped.

## Upgrade

```powershell
sc.exe stop SakerSync
Copy-Item .\saker-sync.exe "C:\Program Files\Saker Sync\saker-sync.exe"
sc.exe start SakerSync
```

## Uninstall

```powershell
& "C:\Program Files\Saker Sync\saker-sync.exe" uninstall              # keeps the data
& "C:\Program Files\Saker Sync\saker-sync.exe" uninstall --remove-data
```

Then delete `C:\Program Files\Saker Sync`.

## Reaching it from the internet

Forward TCP 443 on your router to this PC's port (8443 by default), choose “From the
internet, with my domain” in the setup, and if Windows treats the network as Public, reinstall
with `--firewall-profile any`. The admin pages stay limited to your own network.
