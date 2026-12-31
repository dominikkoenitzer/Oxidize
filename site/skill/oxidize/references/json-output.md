# JSON output

Every command takes `--json` and prints exactly one pretty-printed JSON document on stdout. Warnings go to stderr as `warning: <message>`; `list` can print one when Store apps cannot be read. A command line that does not parse prints its message on stderr, not JSON, and exits with 2.

Optional fields are `null`, not left out, unless a field below is marked as sometimes missing. There is no `dry_run` field. A dry run of `uninstall` has fields of its own, listed there; every other command has the same shape in a dry run as in a real run, except `backups --delete` and `--clear`, whose list is `would_delete`, and `clean`, which prints what it would clean.

## Errors

A run that fails before it has a result prints one object instead:

```json
{ "error": { "code": "not_found", "message": "no installed program or Store app matches \"Example Player\"" } }
```

| code | exit code | when |
|---|---|---|
| `error` | 1 | any other error |
| `not_found` | 1 | no installed program, Store app or backup answers to the name |
| `ambiguous` | 1 | several programs, apps or backups answer to the name; `message` lists them with their ids |
| `usage` | 2 | the command does not take a flag it was given, such as `--dry-run` with `mcp` |
| `still_installed` | 3 | the uninstaller ended, but the program is still registered after the wait for its entry to go |
| `incomplete` | 4 | an item failed or something is left |
| `cancelled` | 5 | a question was answered no, `--json` ran without `-y`, or the Windows prompt of `--elevate` was declined |

A run that already printed its result prints no error object. It only exits with the code from this table: an uninstall whose uninstaller ended while the program stays registered (3), a wait for the uninstaller that ran out (1, with `error`), a removal, restore or `backups --clear` with a failed item (4), a question answered no (5).

## Shared values

Enum values, exactly as printed:

| field | values |
|---|---|
| `confidence` | `"High"`, `"Medium"`, `"Low"` |
| `kind` of a leftover | `"RegistryKey"`, `"RegistryValue"`, `"File"`, `"Directory"`, `"Service"`, `"ScheduledTask"`, `"PathEntry"`, `"FirewallRule"` |
| `hive` | `"LocalMachine"`, `"CurrentUser"` |
| `view` | `"Native64"`, `"Wow6432"` |
| `signature` | `"none"`, `"developer"`, `"enterprise"`, `"store"`, `"system"` |
| `level` | `"high"`, `"medium"`, `"low"` |

### Program

| field | type |
|---|---|
| `registry_key` | string, the program's id |
| `source` | `{ "hive", "view" }` |
| `display_name` | string |
| `display_version` | string or null |
| `publisher` | string or null |
| `install_date` | string `YYYY-MM-DD` or null |
| `install_location` | string or null |
| `display_icon` | string or null |
| `estimated_size_kb` | number or null |
| `uninstall_string` | string or null |
| `quiet_uninstall_string` | string or null |
| `url_info_about` | string or null |
| `is_windows_installer` | bool |
| `is_system_component` | bool |

### Package (a Store app)

| field | type |
|---|---|
| `family_name` | string, the app's id |
| `full_name` | string |
| `name` | string |
| `display_name` | string |
| `publisher` | string or null |
| `version` | string |
| `signature` | see above |
| `is_framework`, `is_resource`, `is_bundle`, `is_sparse` | bool |
| `program_gone` | only on a package with `is_sparse`, and only when it can be told: bool, whether the program it belongs to is gone. With true the package can be removed |
| `installed_path` | string or null |
| `installed_date` | string `YYYY-MM-DD` or null |
| `dependencies` | array of family names |

### Leftover

| field | type |
|---|---|
| `kind` | see above |
| `confidence` | see above |
| `reason` | string, why it was flagged |
| `path` | string: a file path, a short registry path, or a description for services, tasks, PATH entries and firewall rules |
| `size_bytes` | number or null |
| `is_empty_dir` | bool |
| `hive` | string or null |
| `subpath` | string or null |
| `value_name` | string or null, set when the item is one registry value |
| `name` | string or null: service name, task path or PATH entry text |
| `protected` | string, left out unless the user's protected list keeps this file or folder: why, in one sentence. Such an item is never removed |
| `own_files_list` | `[string]`, left out when empty: the full path of every file in the folder that may be the user's own. `reason` names one and how many more. A program of another name in a folder no entry records is among them too; it does not lower `confidence` |

### ScanReport

`{ "program_name": string, "installed": bool, "items": [Leftover] }`. `installed: true` means the program is still registered and `items` is its current footprint, not leftovers.

### Removal

`null`, or:

```json
{
  "attempted": 0,
  "removed": 0,
  "already_gone": 0,
  "failed": 0,
  "changed": 0,
  "documents": { "count": 0, "bytes": 0, "paths": [] },
  "backup": "Example Player (1)",
  "permanent": false,
  "emptied_folders": [],
  "emptied_keys": [],
  "items": [
    { "path": "...", "status": "removed", "error": null }
  ]
}
```

- `status` is `"removed"`, `"removed_after_restart"` for a service Windows only marked for deletion, `"gone"`, `"failed"`, `"changed"` for an item that stayed because it is not what the list showed any more, `"documents_kept"` for a folder or file that stays for the user's own documents in it, also in a dry run, or `"would_remove"` in a dry run; `error` is set when it failed. `removed` counts both kinds of removal.
- `changed` counts the items that stayed as changed; they are in none of the other counts.
- `documents` is what stays of the user's own documents, with every path. The rest of their folder goes. An item with `"documents_kept"` is in none of the other counts.
- `backup` is the backup name for `oxidize restore`, or null without `--backup`.
- `permanent` is true when no backup was kept, so nothing can be restored.
- `emptied_folders` and `emptied_keys` name a vendor folder or registry key that held nothing but the removed items and was removed with them; they are not in `items` or `removed`. A dry run names the same ones the real run would remove.
- In a dry run, `items` lists every item that would go, `attempted` holds their number, `removed`, `already_gone` and `failed` are 0 and `backup` is null.
- Declined, which is every run with `--json` and without `-y`: all counts 0, `backup` null, `items` empty, exit code 5.
- `null` when nothing reached the confidence level.

### Backup

`{ "id", "name", "path", "program", "created", "items", "size_bytes", "restored", "unreadable" }`. `id` is the backup's folder name, the same as `name`, and `oxidize restore <id>` takes it as an exact match. `created` is `""`: a backup carries no date. Only one made before 0.2.28 has an RFC 3339 time there. `restored` is null until a restore put back every item, then `"yes"`, or an RFC 3339 time when a version before 0.2.28 restored it; `items` still counts what the backup recorded. `unreadable` is true when the backup holds something this version cannot read: `items` may then be 0 although the backup is not empty, and `restore` refuses it.

## list

An array. Each entry is a Program with `"kind": "program"` in front and `"qualified_id"` added, the id that picks this one entry where another has the same `registry_key`: `HKCU\ID`, `HKLM\ID` or `HKLM\WOW6432Node\ID`, which `uninstall` and `scan` take; or a Package with `"kind": "store"` and `"protected"`: the reason the app is never removed, or null when it may go. Reasons: `"part of Windows"`, `"a framework other apps run on"`, `"a resource package of another app"`, `"a bundle, not an app"`, `"belongs to a program; uninstall the program instead"`, `"whether its program is still there cannot be checked now"`, `"a Windows component Oxidize keeps"`, `"<name> depends on it"`.

## uninstall, one program

An object:

| field | |
|---|---|
| `kind` | `"program"` |
| `program` | Program |
| `command` | string, the uninstall command line |
| `uninstaller_step` | whether the uninstaller runs: `{ "action": "run", "silent": bool, "reason" }` or `{ "action": "skip", "reason" }`. Reasons to run: `"Windows Installer product"`, `"installed for all users"`, `"no folder of its own is known"`, `"its folder is asked about and may stay"`, `"owns something machine-wide"`, `"where it is installed is not known"`, `"it is not in the folder its entry records"`, `"asked for"` (with `--use-uninstaller`). Reasons to skip: `"installed for this user only; Oxidize removes all of it"`, `"no longer registered"`. |
| `not_there` | string or null: the program's own folder when it is missing on a connected drive. The user may have moved the program, so ask before you remove it |
| `own_files` | string or null: what to tell the user when the program's own uninstaller runs in a folder that may hold files of their own. It may delete them, and no backup covers that. Read it to the user and let them move the files first |
| `own_files_list` | `[string]`: the full path of every file `own_files` speaks of. Empty when it is null, and when it names no file |
| `level` | the lowest confidence removed, see above |
| `report` | ScanReport, what the removal works from. In a dry run, everything a scan finds as if the program were gone. |
| `seconds` | number, how long the run took |
| `would_close` | dry run only: `[{ "pid", "exe" }]`, the processes that would be closed |
| `would_end` | dry run only: `[{ "pid", "exe" }]`, those of `would_close` with no window that run from the program's own install folder, which the confirmed run ends by id |
| `would_stop` | dry run only: string or null, why the protected list would stop the run before the uninstaller starts: a folder it may delete is, holds or lies in a listed entry, a link in it leads into one or cannot be checked, or the list cannot be used. The run would still close and end what `would_close` and `would_end` name, then stop, and nothing in `would_remove` would go. The run looks again all the same |
| `would_remove` | dry run only: `[Leftover]`, every item that would go |
| `would_empty_folders` | dry run only: `[string]`, the folders that would go too because the removal leaves them empty |
| `would_empty_keys` | dry run only: `[string]`, the vendor keys that would go too because the removal leaves them empty |
| `closed` | missing in a dry run: `[{ "pid", "exe", "how" }]`. `how` is `"closed"` (it closed by itself), `"ended"` (no window, from the program's own install folder, ended by id once confirmed), `"running"` (still running after three seconds, or never asked for want of a window) or `"failed"` (it could not be asked or ended), the last with an `error`. One with no window to be asked through has `"windowless": true`. Any process not `"closed"` or `"ended"` stops the run before the uninstaller, and `error` names it. |
| `uninstaller` | missing in a dry run. `"skipped, <reason>"`, or how it ended: `"finished"`, `"finished, a reboot is required"`, `"finished, a reboot has been started"`, `"reported the product as not installed (1605)"`, `"was cancelled (1602)"`, `"found another installation in progress (1618)"`, `"exited with code N"`, `"ended without an exit code"` or `"was still running after N s"`. `null` when it could not start; `error` says why. |
| `still_installed` | bool, missing in a dry run |
| `remaining` | `[Leftover]`, missing in a dry run: the items at the chosen level that the second scan still found |
| `below_level` | number, missing in a dry run: the items found below the chosen level |
| `kept` | `[Leftover]`, missing in a dry run: those items, with their reasons |
| `unseen` | `[Leftover]`, missing in a dry run: what was on no list before the removal began, so it stayed; also among `remaining` |
| `machine_only` | bool: true when the run was under another account than the one signed in, so it covered only what belongs to the whole PC |
| `nothing_left` | bool, missing in a dry run: the program is gone, every item went and nothing at the chosen level is left |
| `removal` | Removal. In a real run, missing when nothing reached the level or the run stopped before the removal. |
| `error` | string, sometimes missing: why the run stopped early |
| `error_chain` | string, sometimes missing: the whole error with every cause, when it says more than `error`; `error` is then the plain sentence |
| `uninstaller_failed` | sometimes missing, also in a dry run: `{ "kind", "why", "program_gone", "place_known", "items" }`. The program's own uninstaller did not do its work and the program is still registered. `kind` is `"failed"` (it ended with an error code, which for some uninstallers is also a cancel), `"missing"` (its file is gone, no command is recorded, or a game's folder is gone, so its launcher was not opened), `"installer_cache"` (Windows Installer no longer has the package) or `"not_started"` (the launcher that uninstalls a game does not start). `why` is a plain sentence, `program_gone` is true when only the entry and leftovers are there, `place_known` is false when no folder the program is in is known, so that nothing of the list can be removed, and `items` is `[Leftover]`, the program's entry included. Nothing of it was removed. |
| `cancelled` | `true`, sometimes missing: the leftover question was answered no |

The exit code is 0 when nothing at the chosen level is left but items that stayed on purpose (`"changed"` or `"documents_kept"` in `removal`), also where `nothing_left` is false then, 1 with an `error`, 3 when `still_installed` is true otherwise, 4 when an item failed or `remaining` holds anything else, and 5 when cancelled. A wait for the uninstaller that ran out always ends the run with the `error` "The uninstaller may still be running: ...", exit code 1, no longer 3, and nothing more is removed; `uninstaller` then reads `"was still running after N s"`, or `"finished"` when its first process ended while a copy it started was still running.

Cancelled, which is every run with `--json` and without `-y` or `--dry-run`: `{ "kind", "program", "command", "own_files", "cancelled": true }`, exit code 5.

With `--keep`: `{ "kind", "program", "command", "own_files", "uninstaller", "still_installed", "report" }`, in a dry run with `would_stop` in place of `uninstaller` and `still_installed`. `report` holds the leftovers, or the footprint while the program is still registered, which exits with 3. A missing uninstaller ends the run with `error` (1) and has `uninstaller_failed` in place of `report`.

## uninstall, one Store app

`{ "kind": "store", "program": Package, "command", "closed", "uninstaller", "still_installed", "may_come_back", "report", "removal" }`

- `command` is `remove package <full_name> for this user`.
- `closed` lists what ran from the app's install folder and was closed first, as for a program. A dry run has `would_close` instead, and `would_stay` for the processes in it without a window, which cannot be asked and would stop the removal unless the user closes them first. A dry run also has `would_stop`: why the protected list would stop the removal, which Windows deletes the app's data folder with, or null.
- `uninstaller` is `"removed by Windows"` or `"not started, no longer registered"`. It and `still_installed` are missing in a dry run.
- `may_come_back` is present once the app was removed: Windows may bring it back, as it installs the app for every new account.
- `removal` is missing when the report is empty, with `--keep`, or while the app is still registered.
- A removal that fails prints `{ "kind": "store", "program", "command", "error" }` (plus `error_chain` with every cause when it says more than `error`), with `closed` when processes were closed before Windows failed, and exits with 1. An app still registered afterwards exits with 3.

## uninstall, several names

```
{ "programs": [ ... ], "uninstalled": 1, "failed": 0, "cancelled": false, "untouched": [] }
```

Each entry of `programs` is the one-program or Store app object plus `"failed": bool`. A program that stopped with an error is `{ "kind", "program", "command", "error", "failed": true }`, with `error_chain` as above. A program counts as failed when it stopped with an error, is still registered afterwards, has a leftover that failed, or has something left at the chosen level. The batch exits with the code of the first program that failed.

The batch notes the protected list at its start and looks again before each later program. A listed entry gone or no longer readable since then, or an uninstaller still running when the wait ran out, stops the batch after that program: no further uninstaller, Store app removal or leftover removal starts. `programs` holds only what ran, and `untouched` the programs and Store apps not started, each `{ "kind", "program", "command" }` in the order they would have run; it is empty when the batch ran to its end, and its entries count neither in `uninstalled` nor in `failed`. A program whose uninstaller the protected list keeps from starting fails on its own, and the batch goes on.

Cancelled: every entry is `{ "kind", "program", "command", "cancelled": true }`, a program's with `own_files` too, `uninstalled` and `failed` are 0, `cancelled` is true, exit code 5.

## scan

- Without `--remove`: a ScanReport.
- With `--remove`: `{ "report": ScanReport, "removal": Removal }`. Exit code 4 when an item failed, 5 when declined.
- `--remove` on a program that is still installed, without `--dry-run`: `{ "report": ..., "removal": null }` and exit code 1.

## orphans

- Without `--remove`: `{ "folders": [Folder], "dangling": [Leftover] }`. A Folder is `{ "path": string, "size_bytes": number, "modified": string or null }`.
- With `--remove`: `{ "report": { "folders", "dangling" }, "removal": Removal }`. `removal` is null when `dangling` is empty. Exit code 4 when an item failed, 5 when declined.

## trace

Without `--uninstall`: an array, best match first. Each entry is `{ "id", "name", "publisher", "version", "score", "reason" }`. No match prints `[]` with exit code 0. A path in a Store app's own folder, or a process running from there, that no program holds by its install folder or icon is an error with the code `error` instead, also with `--uninstall`, and so is a running process of that name whose location cannot be read when nothing else matched or was read.

With `--uninstall`: the one-program `uninstall` object. No match is an error with the code `not_found`.

## backups

- The list: an array of Backup, newest first.
- `--delete NAME` or `--clear`: `{ "deleted": [names], "cancelled": bool }`. In a dry run the key is `"would_delete"`. With `--json` and without `-y`: `"cancelled": true`, an empty list and exit code 5, but `--clear` with no backup to delete asks nothing, prints `"cancelled": false` and exits with 0. With `--clear`, a backup that could not be deleted is left out of `deleted`, the others still go, and the exit code is 4.

## clean

Without `--yes`, or with `--dry-run`:

```
{ "backup": bool, "analysis": { "findings": [Finding], "elevated": bool, "recycle_bin_days": number, "protected": [string], "machine_only": bool },
  "chosen": [category], "chosen_folders": [path], "chosen_outright": [path], "chosen_bytes": number, "summary": Summary, "orphans_waiting": number }
```

`category` is one of `"temp"`, `"crash-dumps"`, `"recycle-bin"`, `"browser-cache"`, `"component-store"`, `"delivery-optimization"`, `"windows-old"`, `"orphans"`, `"build-output"`. A Finding is `{ "category", "bytes", "count", "size_known", "kept": [Kept], "notes": [string], "needs_admin", "preselected" }`, plus `"folders"` for `orphans`: each `{ "path", "bytes", "modified", "confidence", "reason", "needs_admin", "proven_dead", "own_files_list" }`, the last as in a Leftover, `"dumps"` for `crash-dumps`: each `{ "path", "bytes", "files", "program" }`, with `program` null where the name does not say it, and `"build_folders"` for `build-output`: each `{ "path", "bytes", "unchanged_days", "checkout" }`, with `checkout` the git checkout it lies in or null. Each of the three is left out when empty. `"skipped": true` marks a category that was not looked into as it was not asked for: `build-output` without `--build-output`; such a finding is empty, and `skipped` is left out otherwise. `proven_dead` is always false and `chosen_outright` always empty; both are kept for scripts that read them. `backup` is true with `--backup`; when false, every chosen folder of a removed program is deleted for good. `size_known` is false for the component store, whose cleanup only DISM can size. A Kept is `{ "code", "reason", "count", "bytes" }`, with `code` one of `"recent"`, `"recently_deleted"`, `"in_use"`, `"changed"`, `"documents"`, `"protected"`, `"repository"`, `"access_denied"`, `"unreadable"`, `"needs_admin"`, `"running"`, `"pinned"`, `"left_out"`, `"uncommitted"`, `"checkout_unknown"`, `"failed"`.

With `--yes`:

```
{ "cleaned": [ { "category", "freed", "removed", "kept": [Kept], "backup", "notes" } ], "freed": number,
  "summary": Summary, "machine_only": bool, "orphans_waiting": number }
```

`backup` is the backup the folders of removed programs went into, or null; it is always null without `--backup`. A category with a `failed` entry in `kept` makes the exit code 4. A category asked for by name that could not be tried, as it needs administrator rights or its count failed, is in `cleaned` with nothing removed and its reason in `kept`, and makes the exit code 4 too. One asked for by name of which everything stays, or that holds nothing, is in `cleaned` too, with nothing removed, its `kept` and `notes`, and leaves the exit code 0.

Both shapes: a Summary is `{ "bytes", "count", "protected": { "count", "bytes" }, "categories" }`, with `categories` the same three per category id; before a cleaning it counts what each category holds, after it what went, and `protected` what the protected list kept. `machine_only` is true when the run is not under the account that is signed in, so what belongs to an account is left out. `orphans_waiting` is the number of Medium folders of removed programs that `--medium` would add, 0 unless `--orphans` was given.

With `--traces`: `{ "traces": [Trace], "count": number, "bytes": number }`, with `--yes` `"cleared"` in place of `"traces"`. A Trace is `{ "trace", "count", "bytes", "count_known", "kept": [Kept], "notes" }`: `trace` is one of `"recent-items"`, `"jump-lists"`, `"recent-docs"`, `"dialog-history"`, `"run-history"`, `"typed-paths"`, `"search-history"`, `"launch-counts"`, `"thumbnails"`, `"clipboard"`, and `count_known` is false where only the size says anything or Windows does not say. `count` and `bytes` are what would go, or what went. Under another account than the one signed in it prints `{ "traces": [], "count": 0, "bytes": 0, "machine_only": true }`. A trace with a `failed`, `in_use` or `access_denied` entry in `kept` makes the exit code 4.

## restore

```
{ "backup": Backup,
  "items": [ { "path", "ok", "differs", "error" } ] }
```

`differs` is true for an item that stayed because something else is there now; `ok` is then false and `error` says what. In a dry run, `ok` is false, among other cases, for an item whose saved copy is gone or that fails with `already exists`, and the exit code is 0. Otherwise an item with `"ok": false` makes the exit code 4. With `--json` and without `-y` or `--dry-run`, nothing is restored and the run prints an error with the code `cancelled`, exit code 5.
