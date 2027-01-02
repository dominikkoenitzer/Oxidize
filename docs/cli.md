# Command-line reference

Names can be partial. `oxidize uninstall player` is enough if only one program
matches.

```
oxidize uninstall "Example Player"
oxidize scan "Example Player"         works after the program is gone
oxidize scan "Example Player" --remove
oxidize orphans --remove              drops PATH entries, autostart values, browser
                                      entries, services and tasks whose files no
                                      longer exist, and empty entries of removed
                                      Steam games
```

`oxidize scan <program> --remove` is for leftovers of a program that is
already gone; while it is still installed, use `oxidize uninstall`.

`oxidize clean` only shows what it would clean; `--yes` cleans it. Without a
category flag it takes the safe set, with one or more it takes exactly those.
`--orphans` alone takes no folder; `--medium` and `--all` widen it as
for leftovers; a removed program's folder is found by its name alone, so it is
Medium. A file in it that may be your own is named beside it. `--elevate` brings back the elevated run's output, because
`clean` never asks a question.

`oxidize uninstall <program> --yes` removes a program completely in one go.
Whatever runs from its folders is closed first: each process is asked to close
its windows. One without a window that runs from the program's own install
folder cannot be asked, so the plan names it before the question, and once
you confirm it is ended by its process id. Any other process still running
three seconds later stops the run before anything is uninstalled or removed,
and the error names it. Nothing that runs from
anywhere else is touched. A program installed for your user alone,
with no service, firewall rule or machine-wide file or key, is then removed by
Oxidize itself, uninstall entry included, without starting its own
uninstaller, unless its folder may hold files of your own. Any other program
runs its uninstaller first, silently where it supports that. Every
high-confidence leftover that was on the list before goes next, backed up first with
`--backup` (`--medium` adds the plausible ones), and a second scan ends the run with
`Nothing left.` or a list of what is still there and why. What only showed up
after the uninstaller ran stays and is named, with the command that removes it.
Right before each item goes, Oxidize looks once more whose it is: one that
another program has moved into since stays, as "changed since it was shown". `--use-uninstaller`
always runs the program's own uninstaller, `--keep` removes no leftovers, and
`--dry-run` lists every process it would close and every item it would remove.

`oxidize uninstall "Example Player" "Example Editor"` uninstalls several
programs one after another. Every name has to match exactly one program before
anything runs; otherwise nothing runs and the unclear names are listed with
their candidates. An id two entries share, one per user and one per machine
or one in each registry view, is unclear too: put its hive, and `WOW6432Node`
for the 32-bit view, before it to pick one, as the candidates show it:
`oxidize uninstall "HKCU\Lumen_is1"` or `"HKLM\WOW6432Node\Lumen_is1"`.
The plan is shown once, each program then gets its own
leftover scan and removal, and its own backup with `--backup`, and a summary
follows. If any program
failed, the batch exits with the code of the first one that did.
The batch notes the protected list at its start and looks again before each
later program. A listed entry gone or no longer readable since then, or an
uninstaller still running when the wait ran out, stops the batch there: no
further uninstaller, Store app removal or leftover removal starts, and the
summary names what was removed, the listed entry that is gone and the
programs left untouched. `apply_removal_plan` of `oxidize mcp` stops the same
way. A program whose uninstaller the protected list keeps from starting is
not run, and the batch goes on with the next.

A program Windows no longer lists is scanned by name alone. Its publisher,
which tells vendor folders and the vendor's files Windows remembers apart,
comes from the uninstall entry an earlier removal backed up, or else from
the company Windows cached for the program's files; the scan says which.
Name it yourself when neither knows:
`oxidize scan "Example Player" --publisher "Example Corp"`.

`oxidize list` shows Store apps next to programs, marked `store`;
`oxidize list --store` shows only them, and `--system` adds the ones that are
part of Windows. An app Oxidize would never remove, such as the Store itself, a
runtime or the package of a normal program, is marked `protected` with the
reason.

Every leftover has a confidence. High needs the program's name and a second
proof: it is in or points into the install folder, sits under the publisher's
folder or key with the exact name, names a file of the program, or is a path of
its uninstall entry. Found by its name alone it is Medium, listed for a look.
Medium too, with the reason beside it:

- an install folder that may hold files of your own: documents, pictures, films
  or sound, or anything that neither came with the program nor is of a kind
  programs write for themselves. One among your own files, such as in Documents,
  is never High. The folder of a program that is already gone is looked into in
  the same way; nothing tells there what came with the program, so more of them
  are Medium.
  Where no entry records the folder, a program in it with another name is named
  in the reason and stays at its level, since many a program ships such a one.
  Look at the reason before you say yes.
- a folder where a program only keeps its data, when it holds documents, photos,
  drawings, sound, films or archives outside its caches. Settings and databases
  there do not count. A program that lies in AppData itself is looked into like
  any other.
- a vendor's folder with something in it that is not known to be the program's.
- a place all accounts share, when what another person installed on this PC
  cannot be read. Windows shows that only while they are signed in, and only to
  an administrator.

A folder in your profile that carries only the program's name and may hold files
of your own is Low. So is what shares only a part of the program's name, such as
a folder `Studio` or `Inkwell Studio` for Quillmark Studio: it may be another
program's. A folder that holds Documents, another account's profile or
the backups is never removed.

Your own documents in a data folder (AppData or ProgramData) stay when the rest
goes: office documents, photos, films and sound, told by the ending of the file.
They are listed with their number and size, and after the removal a question of
their own asks about them. `-y` and `--json` do not ask it, so there they stay,
at every level. Notes in plain text and databases count as the program's.

A Store app's data folder goes with the app, by Windows itself. When it holds
such documents outside the app's cache and temp folders, the terminal asks about
them before the app goes. Without that yes, and with `-y` or `--json`, the app
stays; the dry run says so in `would_stop` and lists them in `documents`.

`--remove` takes the high-confidence ones;
`--medium` adds the plausible ones, `--all` takes everything listed. The same as
one flag: `--level high`, `--level medium` or `--level low`.

| flag | |
|---|---|
| `--dry-run` | show what would happen, change nothing |
| `-y`, `--yes` | answer yes to every prompt but three, which stay no: your own documents, the list a failed uninstaller leaves, and whether `restore` writes over what is different now |
| `--json` | machine-readable output |
| `--no-color` | plain output without colour |
| `--elevate` | relaunch as administrator |
| `--backup` | keep a backup of what is removed, so `oxidize restore` can put it back |

Without `--backup` a removal is permanent, and a dry run says so.
`--no-backup` is still accepted and changes nothing.

`--dry-run` lists every item a removal would take. `--elevate` waits for the
elevated run and exits with its code. It also prints that run's output for
`list`, `protect` and `clean`, which never ask a question, and for any command
with `--json` or `-y`; otherwise the run keeps its own window for its questions.

When another account's password was typed for the elevated run, the run covers
only what belongs to the whole PC and says so. Nothing in an account's folders
or registry is touched, neither yours nor the other one's; for your part, run
the same command again without `--elevate`.

## Exit codes

| code | |
|---|---|
| 0 | done |
| 1 | error |
| 2 | the command line did not parse, or asked a command for what it does not do |
| 3 | the uninstaller ended, but the program is still registered after the wait for its entry to go |
| 4 | the removal is incomplete: an item failed or something is left |
| 5 | cancelled: a question was answered no, or `--json` ran without `-y` |

An uninstaller still running when the wait ran out is an error, 1, and no
longer 3: what it may still delete cannot be told, so nothing more is removed.

## JSON output

With `--json`, a run that fails before it has a result prints one object
instead: `{"error": {"code": "not_found", "message": "..."}}`. The codes are
`error`, `not_found`, `ambiguous`, `usage`, `still_installed`, `incomplete`
and `cancelled`. A run that already printed its result only sets the exit code,
so stdout always holds one JSON document. A command line that does not parse
prints its message on stderr, not JSON, and exits with 2. A command that would ask a question
needs `-y` as well; without it the answer is no.

When a program needs its own uninstaller and that ends with an error, its file
is gone or Windows Installer no longer has the package it needs, and the
program is still registered, `oxidize uninstall` lists what the program has and
asks whether to remove the items at the chosen level without its uninstaller.
Enter means no, and neither `--yes` nor `--json` answers it. The program's own
entry goes last, and only when its folder is gone. Where its entry names no
folder at all, the program counts as still installed: the list is shown, and
nothing of it can go. While the drive of the program is not connected, the run
ends with an error and lists nothing, also for a program Oxidize would remove
without its uninstaller. A program installed for you alone runs its uninstaller
where its entry records no folder, or where it is a launcher's game that is not
in its folder: nobody can say then where it is. A program with no uninstall
command never
goes without this question; one that Oxidize removes without its uninstaller
(see `uninstaller_step`) does not, as nothing is run for it. A program
installed for all users whose uninstaller ended with an error needs an elevated
terminal first, since that may be all it lacked. With `--json` the list stands
in `uninstaller_failed`: `kind` (`failed`, `missing`, `installer_cache` or `not_started`),
`why`, `program_gone`, `place_known` (false when no folder the program is in is
known) and `items`.

Some games are uninstalled by their store's launcher, which their command only
hands a link. When the folder of the game is gone, the launcher is not opened,
and the run goes on to the same list and question (`kind` is `missing`); so it
does when the launcher is missing or does not start (`not_started`). Only a
folder that the entry of the game records tells where the game is, never the
folder of the launcher or of an icon.

`oxidize uninstall <program> --yes --json` prints `nothing_left`,
`still_installed`, `remaining` (what the second scan still found, with
reasons), `below_level` and `kept` (the items below the chosen level, with
reasons), `unseen` (what was on no list before the removal began, so it
stayed), `machine_only` (true when the run covered only the whole PC), `closed` (the processes it closed), `uninstaller`,
`uninstaller_step`, `removal` (with the `backup` name, and `permanent`, true
when no backup was kept, and `documents`, the `count`, `bytes` and `paths` of
your own documents that stay) and `seconds`; a run that stopped early has
`error`, the plain sentence, and `error_chain` with every cause when that
says more. A dry
run has `would_close`, `would_end` and `would_remove` instead, and
`would_empty_folders` and `would_empty_keys`, what goes too because the
removal leaves it empty; the dry run and the question in the terminal list
those as well. A dry run also has `would_stop`, for a program and for a Store
app: why the protected list would stop the run before the uninstaller or the
app's removal starts, or null. A program also has `not_there`: its own folder
when that is missing on a drive that is connected, or null. You may have moved
it, so the plan in the terminal names the folder too. And it has `own_files`: a
sentence when the program's own uninstaller runs in a folder that may hold
files of your own, or null. It may delete them, and `--backup` does not cover
that, so the terminal says it before the question too, with `--keep` and `-y`
as well. The sentence names one file and how many more; `own_files_list` has
each of them, as it has on every folder in the list. For a program the run then still closes and
ends what `would_close` and `would_end` name, stops before the uninstaller,
and nothing in `would_remove` goes; the run looks at the list again all the
same. With several names a batch
prints `{"programs": [...], "uninstalled", "failed", "cancelled", "untouched"}`;
`untouched` lists the programs and Store apps a stopped batch did not start,
each `{"kind", "program", "command"}` in the order they would have run, and
is empty when the batch ran to its end. A single
name keeps the single-program shape. `oxidize scan <program> --json` prints
`program_name`, `installed` and `items`. In `oxidize list --json` every entry
has a `kind`, `program` or `store`; a program also has `qualified_id`, its
hive, view and id (`HKCU\ID`, `HKLM\ID`, `HKLM\WOW6432Node\ID`), which names
one of several copies that share a registry id.

`oxidize clean --json` prints `backup` (whether the folders of removed
programs would go into one), `analysis` (each category in `findings` with
`bytes`, `count`, `kept`, `notes`, `needs_admin` and `preselected`, and the
`folders` of removed programs with their confidence), `chosen`,
`chosen_folders` and `chosen_bytes`. Each `kept` entry has a `code`
(`recent`, `recently_deleted`, `in_use`, `changed`, `documents`, `protected`, `repository`,
`access_denied`, `unreadable`, `needs_admin`, `running`, `left_out`,
`uncommitted`, `checkout_unknown`, `failed`), the
`reason` in words, a
`count` and `bytes`. With `--yes` it prints `cleaned`, one entry per category
with `freed`, `removed`, `kept`, `backup` and `notes`, and the total `freed`;
a category that did not clean fully exits with 4, and so does one asked
for by name that could not be tried; it is in `cleaned` with its reason.
One asked for by name that holds nothing, or of which everything stays, is in
`cleaned` too, with nothing removed, and the exit code stays 0 for it. Both
the plan and the cleaning carry a `summary` to
compare runs by: `bytes`, `count` and `protected` (the `count` and `bytes`
the protected list kept), in total and per category id under `categories`.
Before a cleaning it counts what each category holds, after it what went.
A protected folder is never entered, so it counts as one item of 0 bytes.
The two that Windows cleans itself differ: a protected component store counts
no item, a protected Delivery Optimization cache its files and their size.
`oxidize clean --traces --json` prints `traces`, one entry per trace with `trace`, `count`, `bytes`,
`count_known`, `kept` and `notes`, and the totals `count` and `bytes`; with
`--yes` the entries are in `cleared`. A jump list kept for its pinned items
has the code `pinned`.

`oxidize protect --check <path> --json` prints `path` as given, `resolved`
(the full path as compared: variables expanded, its real name, lower case),
`protected`, `by` (the entry as written that covers it, or `null`) and
`holds`, the entries inside it, which keep it from being removed as a whole.
Without `--check` it prints the list's `file`, `files`, every file the
entries come from (this account's own list, then the signed-in user's where
that holds as well), and its `entries`.

The protected list holds for `uninstall`, `scan --remove`, `orphans --remove`
and the MCP server as well as for `clean`: a listed file or folder, one inside
it or a folder holding one is never removed, with or without `--yes`,
`--medium` or `--all`. In the JSON of a scan such an item carries
`"protected"`, the sentence why, and in a removal its `status` is a failure
with that sentence; a dry run shows it the same way, never as one that goes.
An uninstaller whose install or data folder holds a listed entry is not
started, and one that deleted a listed entry anyway ends the run with an
error naming it. The folder the uninstaller itself lies in is checked as a
whole as well, so for an uninstaller in a launcher's folder one listed folder
in it, such as saved games, keeps every game of that launcher from being
uninstalled. With any entry on the list, these folders, the launcher's
included, are also looked through for links into the list: a subfolder that
cannot be read or more than 500,000 entries there keep every game of that
launcher from being uninstalled, and the sentence says how to go on. When
Oxidize cannot tell the signed-in user from the shell window of its desktop,
as in a remote shell, a task without a session, a replacement shell,
while Explorer restarts or in a run as SYSTEM, it cannot tell that user's
list either, so nothing is removed or cleaned, and the run says so.

## What gets checked

Registry keys and values under `SOFTWARE` in HKCU and HKLM, both 32- and
64-bit views, App Paths and autostart entries, and the entries that let
extensions in Chrome, Chromium, Edge, Brave and Firefox talk to a program.
Folders under Program Files, ProgramData, AppData, the Start Menu, Startup and the
Desktop. Services, scheduled tasks, firewall rules and PATH entries. Link
types (`name://` links, also the ones a browser hands to the program), file
types and open-with entries whose command runs from the program's folder,
shortcuts that lead into it whatever they are called, its folders in your
temp folder, other uninstall entries left pointing into it, and the vendor's
own key in your registry when nothing else of theirs is installed, Store
apps included. Windows' own locations are never touched, and a vendor folder
that also holds other products is never removed as a whole. One that held
nothing but the program, folder or key, goes with it.

`oxidize uninstall` also removes Store apps, by name or family name, alone or
in a batch with programs. Windows removes the app for the current user only,
and its data with it; reinstalling means the Store. That removal cannot be
backed up. What runs from the app's folder is closed first, as for a program,
and one that stays, a helper without a window too, stops the removal. A data folder left in
`%LOCALAPPDATA%\Packages` afterwards is a high-confidence leftover, name
matches elsewhere are medium at most, and both go like any other leftover,
into a backup with `--backup`. A protected app is never removed, and Windows may bring back an app
it installs for every new account. A package that only gives an installed
program its place in Windows goes with that program; once the program is proven
gone, the package can be removed by itself, and the dry run says so.
