# Command reference

`oxidize <command> [arguments] [flags]`. `oxidize --help` and `oxidize <command> --help` print the same, `oxidize --version` the version.

## Global flags

These work with every command, before or after it.

| flag | effect |
|---|---|
| `--dry-run` | Show what would happen, change nothing. No question is asked. |
| `-y`, `--yes` | Answer yes to every question but three, which stay no: the one about the user's own documents, the one about the list a failed uninstaller leaves, and whether `restore` writes over a value, key or task that is different now. |
| `--json` | Print one JSON document on stdout instead of text. Never asks; without `-y` every question counts as no. |
| `--no-color` | Plain text without colour. `--json` implies it. |
| `--backup` | Keep a backup of what is removed, so `restore` can put it back. Without it, removals are permanent. |
| `--no-backup` | Still accepted; changes nothing, since no backup is the default. |
| `--elevate` | Run the same command again as administrator, after a Windows prompt, in a new window. Oxidize waits for it and exits with its exit code. It also prints that run's stdout and stderr for `list`, `protect` and `clean`, which never ask a question, and for any command with `--json` or `-y`; otherwise the run keeps its own window for its questions and its output stays there. When another account's password was typed, the run covers only what belongs to the whole PC and says so. A declined prompt exits with 5. Without effect when Oxidize already runs as administrator. |

## Confidence levels

Every leftover has a confidence: `High`, `Medium` or `Low`. `High` needs the program's name and a second proof that the item is the program's: it is in or points into the install folder, sits under the publisher's folder or key with the exact name, names a file of the program, or is a path of its uninstall entry. Found by its name alone it is `Medium`: listed for a look, never taken by default. Also `Medium`: an install folder that may hold a person's files, a vendor's folder with something in it that is not known to be the program's, and a place all accounts share when what another person installed cannot be read. A folder in the profile that carries only the name and may hold a person's files is `Low`, and so is what shares only a part of the program's name, such as `Studio` or `Inkwell Studio` for Quillmark Studio, since it may be another program's. Removal takes High only. These flags widen it, on `uninstall`, `scan` and `trace`:

| flag | removes |
|---|---|
| (none), `--level high` | High |
| `--medium`, `--level medium` | High and Medium |
| `--all`, `--level low` | High, Medium and Low |

`--level all` is the same as `--level low`. `--level` cannot be combined with `--medium` or `--all`.

## list

`oxidize list [FILTER] [--system] [--store] [--sort name|size|date|publisher]`

Lists installed programs and Store apps. Reads only.

- `FILTER`: only entries whose name or publisher contains this text, case-insensitive.
- `--system`: also hidden system components and the Store apps that are part of Windows.
- `--store`: only Store apps.
- `--sort`: `name` (default), `size`, `date` or `publisher`.

## uninstall

`oxidize uninstall PROGRAM... [--silent] [--keep] [--use-uninstaller] [--medium | --all | --level LEVEL]`

Removes each program completely: closes what runs from its folders, runs its own uninstaller when one is needed, removes the leftovers at the chosen level that were on the first list, backed up first with `--backup`, then scans again.

- `PROGRAM`: a name, a unique part of it, or its id: the `registry_key` of a program or the `family_name` of a Store app. Matching tries the exact id, then the exact name, then a unique part of the name. An id that two entries share, in HKLM and HKCU or in both registry views, matches all of them and is `ambiguous`; the candidates are listed with the id that picks each, the hive and, for the 32-bit view, `WOW6432Node` before it: `HKCU\Lumen_is1`, `HKLM\Lumen_is1`, `HKLM\WOW6432Node\Lumen_is1`. The same form works in `scan` and in the MCP tools.
- Several names run one after another. Every name must match exactly one program before anything runs; otherwise nothing runs and the unclear names are listed with their candidates. A listed entry gone or no longer readable since the batch started, or an uninstaller still running when the wait ran out, stops the batch: nothing further starts, and the programs not started are named, in `untouched` with `--json`.
- Closing: a process whose executable lies in the program's install folder, or in a folder the scan gives the program at High confidence, is asked to close its windows. One without a window that runs from the program's own install folder is named under the plan and, once the run is confirmed by the prompt or `--yes`, ended by its id. Any other process still running three seconds later, or without a window elsewhere, stops the run with an error before the uninstaller or any removal. Processes in the Windows folder, Oxidize itself and the processes that started it are never closed.
- The uninstaller is skipped when the program is registered for the current user only, has a folder of its own that holds no files of a person's, is in a place its entry tells (a launcher's game also has to be in that folder), is not a Windows Installer product, and owns nothing machine-wide: no service, firewall rule, or key, value or PATH entry in HKLM, and no file under Program Files, ProgramData or the Public folder. Oxidize then removes all of it itself, the uninstall entry included. Every other program runs its uninstaller first.
- `--use-uninstaller`: always run the program's own uninstaller.
- `--silent`: use the program's unattended uninstall switches where it has them. For Windows Installer products this adds `/qn /norestart`, for an uninstaller named `unins000.exe` (or another number) without a recorded quiet command `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`, and for an uninstaller whose file carries the stamp of another widely used install system, `/S`. A program without any of these runs its normal uninstall command. `-y` and `--json` imply `--silent`.
- Waiting: with `-y`, `--json` or unattended switches, Oxidize waits up to 60 seconds for the uninstaller to end and up to 60 more for the program to leave the list. Otherwise it waits until the uninstaller ends, then up to two minutes for the program to leave the list.
- `--keep`: run the uninstaller, then show the leftovers and remove nothing. Nothing is closed, and the uninstaller always runs. A Store app is still removed by Windows with `--keep`, so what runs from its folder is still closed first.
- Questions: "Remove it completely? Running copies are asked to close first." (with `--keep`: "Run the uninstaller?"; with several names: "Run N uninstallers?"), then "Remove N items permanently?", which defaults to no ("Remove N items? Backups are kept for restore." with `--backup`, which defaults to yes). For a Store app: "Remove the Store app?", which defaults to no.
- After an uninstaller, leftovers are removed only once the program has left the list.
- Some of Windows' records of a removed file, such as the history of a shortcut, only show once the file is gone. Such records under a registry key that was shown and chosen go in one more pass, into the same backup, and a last scan follows. There is never a third pass. Anything else that only shows up after the uninstaller stays and is named, with the `scan --remove` command for it.
- Right before an item goes, Oxidize looks once more at what is installed. One that another program has moved into since the list was made stays, as changed since it was shown.
- The user's own documents in a data folder (AppData or ProgramData) never go with the rest, at any level: office documents, photos, films and sound, told by the ending of the file. Only a question of its own in a terminal or in the window takes them. With `-y` or `--json` it is not asked and they stay. Plain text and databases count as the program's.
- A Store app whose data folder holds such documents outside its cache and temp folders stays with `-y` or `--json`, as Windows would delete them with it. In a terminal without `-y` a question of its own asks about them first.
- The last scan ends the run with `Nothing left.` or a list of what is still there and why. Items below the chosen level are counted as kept.
- `--dry-run`: lists every process it would close and every item it would remove, and says whether the uninstaller would run. Nothing is closed, started or removed.
- A Store app guarded as `protected` in `list` is refused. Removing a Store app cannot be backed up; its leftovers found afterwards are, with `--backup`. What runs from the app's install folder is closed first, as for a program; one that stays stops the removal. A helper with no window is named in `would_stay` (dry run) or with `"windowless": true` in `closed`.

## scan

`oxidize scan PROGRAM [--publisher TEXT] [--remove [--medium | --all | --level LEVEL]]`

Finds a program's leftovers. Reads only unless `--remove` is given.

- `PROGRAM`: a name, a unique part of it, or its registry id. A program that is not installed is scanned by name.
- `--publisher`: the publisher, so vendor folders are recognised when scanning by name. Without it, the publisher comes from the uninstall entry a backup of an earlier removal holds, or from the company Windows cached for files it shows under the program's name; the text output says which.
- `--remove`: remove what was found at the chosen level, after a question. Refused while the program is still installed, except with `--dry-run`.
- A name that only matches a Store app is refused; use `uninstall` for those.

## orphans

`oxidize orphans [--remove]`

Lists folders no installed program claims, and PATH entries, autostart values, native messaging hosts of browsers, services and tasks that point to files that no longer exist, and the empty uninstall entries of removed Steam games. Reads only unless `--remove` is given.

- `--remove`: remove the dangling references, after a question. The folders are listed only and never removed by this command.

## trace

`oxidize trace EXE_OR_PROCESS [--uninstall [--silent] [--keep] [--medium | --all | --level LEVEL]]`

Finds the program behind a running process or an executable.

- `EXE_OR_PROCESS`: a path to an `.exe` or a folder, or the name of a running process. A bare name is the running process first, then a file or folder of that name in the current folder; write `.\NAME` for the one in the folder. When a process of that name runs and its location cannot be read, trace takes no file or folder of that name for it and ends with an error, unless another copy can be read or a program's icon has that name. A program from the Store is refused, with its name.
- `--uninstall`: remove the best match completely, as `uninstall` does. Refused when two programs match equally well or the best score is below 80.
- `--silent`, `--keep`: as for `uninstall`, with `--uninstall` only.

## backups

`oxidize backups [--delete NAME | --clear]`

Lists the backups of earlier removals, newest first. Reads only unless a delete flag is given.

- `--delete NAME`: delete one backup, after a question that defaults to no. `NAME` is matched as for `restore`.
- `--clear`: delete every backup, after a question that defaults to no. A backup that cannot be deleted stays, and the others still go.
- Only folders inside the backups folder are ever deleted.
- A backup that holds something this version cannot read says so in the list and in the question before it is deleted, and `restore` refuses it. It may come from a newer version or be damaged. It is not empty, also when it lists `? items`.

## restore

`oxidize restore NAME`

Puts back everything a backup holds, in reverse order of removal, after the question "Restore N items of PROGRAM from NAME?", which defaults to yes; a backup restored before is asked about again, and that question defaults to no. `-y` skips either; with `--json` it needs `-y`, or nothing is restored.

- `NAME`: the backup's `id` or name as shown by `oxidize backups`, which matches exactly, or a part of it or of the program name that matches exactly one backup. Case does not matter. A part that matches several backups is refused.
- With `--dry-run` it asks nothing, checks that the saved copies are still in the backup, fails an item with `already exists` if something is at its old path again, and restores nothing.
- Files and folders: an item fails with `already exists` if something is at its old path. Restoring the same backup twice is harmless for files and folders, and what is already back as it was counts as done.
- A registry value, key or task that is different now stays as it is and is listed as kept. In a terminal each one gets a question of its own, which defaults to no; `-y` and `--json` never replace one. Registry keys are merged with `reg import`.
- A folder that was only partly removed gets back what it lacks. Files in it that are different now stay, and the backup keeps its own copies. PATH entries go back at their old position unless already present.
- The backup folder is kept afterwards.

## clean

`oxidize clean [--temp] [--crash-dumps [--dump PATH]... [--skip-dumps-of PROGRAM]...] [--recycle-bin] [--browser-cache] [--component-store] [--delivery-optimization] [--windows-old] [--orphans [--medium | --all | --level LEVEL]] [--build-output] [--recycle-bin-days DAYS]`

`oxidize clean --traces`

Counts what each category holds, from the files themselves, and what stays and why. Reads only unless `--yes` is given; then it cleans and reports per category what was freed and what stayed. It never asks a question, so `--elevate` always brings the elevated run's output back.

- Without a category flag the safe set is chosen: `--temp`, `--crash-dumps`, `--browser-cache`. Folders of removed programs are found by name alone, so they are Medium and never in it. With flags, exactly those.
- `--traces`: no category at all, only usage traces: recent items, jump lists, recent documents, the Open and Save history, Run history, typed paths and searches in File Explorer, program launch counts, the thumbnail cache and the clipboard history. The files they point to stay, and so do pinned items. What is cleared cannot be put back; `--backup` keeps nothing of it. It cannot be combined with a category flag. Without `--yes` it shows what it would clear; a list that did not clear fully makes the exit code 4.
- `--temp`: files neither written nor created for 7 days, in the user's temp folder and in Windows' own (`%SystemRoot%\Temp`, administrator only). A file another program holds open stays, and a folder a program runs from stays whole. A git repository (a folder with a `.git` folder or file, or a bare repository) is never entered and stays whole however old, counted in `kept` with the code `repository`.
- `--crash-dumps`: `.dmp` files in `%LOCALAPPDATA%\CrashDumps`, `%SystemRoot%\Minidump`, `%SystemRoot%\LiveKernelReports` and `MEMORY.DMP`, and the queued and archived error reports under `Microsoft\Windows\WER`, when they have not changed for 7 days. The machine-wide ones need administrator rights. The plan lists each dump under `dumps`: a dump file, or an error report's folder, with the program it belongs to where its name says it.
- `--dump PATH`, with `--crash-dumps`: clean only this dump, a path as `dumps` lists it. Give it once for each dump. A path that is not among the dumps found is named in `notes`.
- `--skip-dumps-of PROGRAM`, with `--crash-dumps`: leave the dumps of this program, by its file name with or without `.exe`, in any case. Give it once for each program. When no dump that would go is of a program named, all dumps stay and `notes` says so. What either flag leaves stays, counted in `kept` with the code `left_out`.
- `--recycle-bin`: items in the user's Recycle Bin on every fixed drive deleted at least `--recycle-bin-days` ago (30 by default). Never chosen by itself.
- `--browser-cache`: only the folders `Cache`, `Code Cache`, `GPUCache`, `DawnCache`, `DawnGraphiteCache`, `DawnWebGPUCache` and `Media Cache` of each Chromium profile (Chrome, Edge, Brave, Vivaldi, Chromium and their beta channels), the shared shader caches beside them, and `cache2`, `startupCache` and `jumpListCache` of Firefox profiles. A browser that is running is skipped.
- `--component-store`: runs `dism /Online /English /Cleanup-Image /StartComponentCleanup`, never `/ResetBase`. Administrator only. The space freed is measured on the drive afterwards.
- `--delivery-optimization`: runs `Delete-DeliveryOptimizationCache -Force`. Administrator only.
- `--windows-old`: removes `Windows.old` through Disk Cleanup's previous-installations handler. Administrator only, never chosen by itself, and the previous Windows cannot come back afterwards. It can hold the only copy of a person's documents, and they cannot be brought back; `notes` says what was counted there.
- `--orphans`: folders no installed program claims, under the roots `orphans` reads. A folder named like a program Oxidize or Windows Installer removed is Medium, as only the name is left to match it by; every other is Low. `--orphans` alone takes no folder; `--medium`, `--all` or `--level` widen it. With `--backup` they are moved into a backup like leftovers; without it they are deleted for good. A backup on the same drive frees nothing until it is deleted.
- `--build-output`: folders a build or package tool marked as its cache with a `CACHEDIR.TAG` file that starts with the Cache Directory Tagging signature, with a project file beside it (`Cargo.toml`, `package.json`, `pyproject.toml`, `setup.py`, `CMakeLists.txt`, `meson.build`, `build.gradle`, `build.gradle.kts`, `settings.gradle`, `go.mod` or a `.csproj`, `.fsproj`, `.vbproj` or `.vcxproj` file) or ignored by git in its checkout, found up to six folders deep in the user's profile and never in the temp folders, with nothing in them changed for 30 days. Never chosen by itself, and deleted without a backup: the tool makes them again. One in a git checkout goes only while `git status` shows no changed, staged or untracked file there (`uncommitted` in `kept`); with administrator rights git is not run, since a checkout's own settings can start programs, and such a folder stays (`checkout_unknown`). A git repository inside one keeps it (`repository`), and so does a program running from it or a file in it that is open (`in_use`). A cloud placeholder or another file whose data may live elsewhere keeps it too (`unreadable`). Each folder is checked again right before it goes, and goes whole or not at all. The plan lists them under `build_folders`. A tagged folder with neither a project file nor git ignoring it is not listed at all; with administrator rights git is not asked, so only the project file counts. Build output is looked for only with this flag; without it the finding is empty and has `skipped` set.
- Folders and files listed in `%LOCALAPPDATA%\Oxidize\protected.txt` are never cleaned, with everything inside them; a folder that holds one is never removed as a whole. The list holds for uninstalls, leftovers, orphans and the MCP server too; see SKILL.md.
- Without `--backup` all the chosen folders of removed programs are deleted for good, and the plan says so. Nothing else the command cleans is backed up.
- With `--json`, the plan and the run both carry `summary`: `bytes`, `count` and `protected` (`count` and `bytes` the protected list kept), in total and per category id under `categories`. A protected folder is never entered, so it counts as one item of 0 bytes. The two that Windows cleans itself differ: a protected component store counts no item, a protected Delivery Optimization cache its files and their size. Compare two runs by it.

## protect

`oxidize protect [--check PATH]`

Reads only. Without `--check` it prints the protected list; with `--json`, its `file`, `files` (every file the entries come from: this account's own list, then the signed-in user's where that holds as well) and `entries`. A line of the file that is not a full path once `%VAR%` references are expanded, that holds a character Windows never allows in a path, or that names a whole drive, protects nothing and stops every removal and every cleaning until it is mended; `protect` then ends with the sentence that names the line. A line is a path as it stands: ` # note` behind a path is part of it, and only a line that starts with `#` is a note. When a line holds ` #` and names nothing that is there while the part before ` #` is, `protect` says so in one sentence on stderr for each such line; the line keeps its meaning.

- `--check PATH`: whether `PATH` is listed itself or lies inside a listed folder. `%VAR%` references are expanded and a relative path is taken from the current folder. The comparison is by the full real name, so a folder reached through a junction answers by either name, and `C:\Tools\wt` is not covered by `C:\Tools\wt-old`.
- `--json` prints `path`, `resolved` (the full path as compared, lower case), `protected`, `by` (the entry as written that covers it, or `null`) and `holds` (entries inside it; such a folder is cleaned but never removed as a whole). The exit code is 0 either way.

## Backup folder

`%LOCALAPPDATA%\Oxidize\backups\<program> (1)\`. The next backups of the same program get ` (2)`, ` (3)` and so on, and a number is never used again, also after its backup was deleted. The name holds no date. Backups made before 0.2.28 keep theirs: `<YYYY-MM-DD HHMMSS> <program>`.

| removed item | what the backup keeps |
|---|---|
| registry key | a `.reg` export under `registry\`, checked before the key is deleted; if the check fails, the key stays |
| registry value, firewall rule | the value and its type, in `manifest.json` |
| file, folder | the item itself, moved to `files\<drive letter>\<rest of the path>` |
| scheduled task | its XML definition, copied to `tasks\` |
| service | its registry key as a `.reg` export; the service is then stopped and deleted |
| PATH entry | the entry and its position, in `manifest.json` |

`manifest.json` records every step; `restore` replays it. If the backup folder cannot be created, nothing is removed.

## Where it looks

Registry keys and values under `SOFTWARE` in HKCU and HKLM, in both the 32- and 64-bit views, App Paths and autostart entries, and native messaging hosts in Chrome, Chromium, Edge, Brave and Firefox whose manifest lies in the program's folder. Folders under Program Files, ProgramData, AppData, the Start Menu, Startup and the Desktop. Services, scheduled tasks, firewall rules and PATH entries. Link types (`name://` links) and file types whose command runs from the program's folder, open-with entries, shortcuts, scheduled tasks and autostart values that lead into the program's folder whatever they are called, its folders in the user's temp folder, other uninstall entries left pointing into it, and the vendor's own key under `HKCU\Software` when nothing else of the vendor's is installed. Where other programs registered themselves in that key, as with a browser's native messaging hosts, only the subkeys that go with the program are taken. COM classes whose servers are all files of the program go too, and once the program is gone, so do the notification settings, Start menu records and taskbar usage Windows keeps under its app id (`com.vendor.product`). A vendor folder or key that held nothing but the program goes with it.

## What it never removes

- Drive roots, the Windows folder and everything under it.
- The scanned roots themselves (Program Files, ProgramData, AppData, the Start Menu, Startup, the Desktop), the user profile, the Users folder, the Public folder, Documents and `%LOCALAPPDATA%\Packages`.
- A vendor folder that also holds other products.
- Subkeys of the vendor's key that name another program's files or hold what other programs registered there.
- Scheduled tasks under `\Microsoft`.
- Store apps that are part of Windows, frameworks, resource packages, bundles, packages that belong to a normal program unless that program is proven gone, apps other apps depend on, and the ones on its keep list: the Store, its helpers, Windows components and app runtimes. `list` shows these as `protected` with the reason.
