# GSW: GeSWall-style isolation for 64-bit Windows 10/11

**Status: never compiled or run on Windows. Treat as a first draft of a kernel driver.
Use only in a virtual machine with a snapshot.** A driver bug can blue-screen or stop a boot.

## Get an installer without building locally
Push this folder to your own GitHub repository (private is fine), open Actions, run "build",
and download the `gsw-setup` artifact. Run `gsw-setup.exe` in the VM. `gsw-setup.exe /uninstall` removes it.

## Build and try by hand (in the VM)
1. Install Visual Studio 2022 (C++), the Windows SDK and the WDK.
2. x64 developer PowerShell (not the default x86 one): `.\scripts\build.ps1`
3. Elevated: `bcdedit /set testsigning on`, reboot. Test-sign `out\gsw.sys` (or enable test signing
   in the driver project), then `.\scripts\install.ps1`.
4. Turn on Driver Verifier for gsw.sys: `verifier /standard /driver gsw.sys`, reboot.
5. `fltmc load gsw`, `.\out\gswctl.exe apply policy.sample.txt`,
   `.\out\gswctl.exe run C:\Windows\System32\cmd.exe`
6. In that cmd: writing to the desktop should fail, writing to Downloads should work,
   listing Documents should fail. `gswctl log` shows denials.

Rules are not saved across reboots; run `apply` again after loading.

## What it enforces on isolated processes
- Files: no writes outside `writable`; no access to `secret`; rename and hard link destinations checked.
- Registry: same model. Processes: children inherit; no tampering with trusted processes.
- Network: outbound blocking of private ranges, or everything.
- Files they create or open for writing are labeled (NTFS kernel EA); running a labeled exe isolates it.

- Clipboard and other programs' windows: blocked unless the policy says `allow`.

- Tray: yellow pop-up for blocked actions (click to open history) an "Isolated programs" window with End task buttons, and "Run isolated...".

- Right-click a program or shortcut: "Run isolated" (Windows 11: under "Show more options").
- A red frame marks the active window of an isolated program.
- Tray: Settings screen and Untrusted files window.

- Policy editor: per-application start mode, network and Allow / Read only / Deny / Redirect rules.
- Extra protection (Settings, Advanced): low integrity for isolated programs (on in new installs), which closes
  the COM, scheduled task and WMI escapes (registry redirection does not work with it); isolating a running program that opens an
  untrusted document; keeping the untrusted mark on copies. Uninstalling restores the folders
  it marked.
- Rule library: ready-made application rules to browse and import.
- `gswctl escape-test`, run isolated, reports which ways out are open.
- History groups repeated lines and can show network blocks only. Settings can stop trusted
  programs loading untrusted libraries (off by default).
- Notifications: cloudy gray for blocked connections, light red for other blocks, sky blue for redirected, green for allowed.
- File redirection (off by default): changes go to private copies under
  %LOCALAPPDATA%\GswRedirect. Folder listings show isolated programs their private
  copies and new files. Limits: renaming a new file over an original is blocked;
  isolated programs cannot create junctions or symbolic links; each application sees
  only its own copies; the store is in the profile of the user who applied the policy;
  deleting a copy brings the original back; system drive only; 64 MB per file. New
  folders cannot be created in redirected places.
- With redirection on, values set or deleted in the user's own HKCU also go to private
  copies, under HKCU\Software\GswRedirect. New keys are created there too and the
  program uses them as its own. Deleting or renaming existing keys is refused, as are
  changes outside HKCU. Delete that key to discard the private copies.

On a desktop with administrator rights (UAC off or the built-in Administrator), Run
isolated removes those rights from the program it starts. Programs that start isolated
automatically are still refused there, and programs that need administrator rights will not run.

The tray icon opens the GSW window (status, running programs, policy, settings, files, history).

Untrusted scripts and installers: with level `all`, a script host (PowerShell, cmd, wscript,
msiexec, rundll32, Python, Java, Node and similar) that opens an untrusted script or library is
isolated, or refused the file if it has administrator rights. Not covered: files that lost the
label (for example unpacked from a zip by Explorer), documents with macros, other interpreters.

Also: an Applications page (browsers, mail, office, readers and more) with isolated profiles for
Edge, Chrome and Firefox; "Allow this..." on a History line; policy import and export; Explorer
commands to mark files trusted or untrusted; an option to treat internet downloads and USB or
network programs as untrusted; popups on or off.

**Trust rules**: trust a publisher (new downloads signed by them run unisolated; script tools and
browsers stay isolated) or name one exact program by SHA-256, to always isolate it or to trust it,
wherever it is. Publisher checks do not check revocation, and removing a publisher does not re-isolate
files already verified. Policy lines: `trust-publisher <name>`, `hash <always|never> <sha256> <size> <name>`.

**Group Policy**: values under HKLM\SOFTWARE\Policies\GSW win over policy.txt. Setup installs
gsw.admx, so they appear in gpedit.msc under Computer Configuration > Administrative Templates >
ModernGesWall. Extra rules listed there add to the user's rules; a more specific user rule can still
take precedence over a broader one.

**Launch prompts** (`ask on|off`, Allow or Deny, themed like the notifications): when a program is stopped because it must run isolated (on
administrator desktops), a question offers to start it isolated. Arguments are not carried over.

When a program runs unisolated because it is trusted (Microsoft-signed, a trusted publisher, or
named by your rules), a green notification says it was allowed. Explorer marks untrusted files with
a red badge (restart Explorer or sign in again after installing).

The main window shows everyday pages; "Show advanced" adds policy rules, trust rules and file lists.

**Keyboard** (`keyboard block|allow`, default block): isolated programs get their desktop without
hook and journal rights, which Windows requires for keyboard hooks and for reading other programs'
key state. Raw input and screen capture are not covered. `gswctl privacy-test`, run from an isolated
Command Prompt, shows what such a program sees.

**Named pipes** (`pipe-secret <name>`): isolated programs cannot connect to the named pipe.

**Devices**: isolated programs have no administrator rights, so Windows itself refuses raw disk and
driver access; writes to USB drives follow the file rules. Camera and microphone are not covered.

Not yet matching classic GeSWall:
rules for other named system objects, screen capture protection.

**Trust Microsoft-signed downloads** (off by default): the tray verifies downloaded .exe files and
lets Microsoft-signed ones run unisolated. Script tools, browsers, and anything started isolated
stay isolated, and a trusted program that loads an untrusted library is isolated.

**Isolated Browsing** in the tray starts Edge with its own profile in %LOCALAPPDATA%\GswEdge and
without the clipboard and window locks (`ui allow` in its application entry).

## Not yet equal to GeSWall
- Screen capture and raw keyboard input are not blocked.
- Clipboard and window limits use job objects: they fail for processes already in another job
  (noted in history), may break programs that sandbox themselves, and reach automatically
  isolated programs up to a second late.
- Brokered escapes: without low integrity, COM servers; also other named pipes and ALPC.
- Documents are isolated only when a program is started with their full path on its command
  line (a double-click). A program already running, Store apps opened without a path, and
  browsers are not covered.
- DLLs from labeled files load into trusted processes unless "Block downloaded libraries" is on.
- Inbound network rules.
- Policy database, management console.
- Elevated programs cannot be isolated; they are refused.
- A copy stays labeled only when one thread holds the original open while creating it.
- Registry rules must use real key names (e.g. ControlSet001, not CurrentControlSet).
- A newly started trusted process is briefly unprotected from isolated ones.
- Processes already running when the driver loads count as trusted.
- Programs that request MAXIMUM_ALLOWED access are treated as writing.

Do not rely on this to contain real malware.
