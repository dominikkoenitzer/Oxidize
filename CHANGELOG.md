# Changelog

## Unreleased

- A scan for `Steam App` and a number, the name of a Steam game's uninstall
  entry, no longer lists parts of Steam itself. It lists the keys Steam left
  of that game, and `oxidize orphans` lists such an entry when it is empty.
- The entry that lets a browser extension talk to a program is found with the
  program's leftovers, in Chrome, Chromium, Edge, Brave and Firefox. `oxidize
  orphans` lists it once its file is gone.

## 0.2.36, 2027-01-01

- Restoring now refuses a backup file that was changed to write outside its
  own key.
- A registry key comes back also when one of its texts has a line in brackets,
  such as `[Section]`. Before, such a backup was refused.
- With backups on, a folder is never moved over a copy that the same backup
  already holds. It stays where it is, and Oxidize says why.
- A folder inside one that was only partly removed counts as restored once the
  outer one has brought it back.
- The dry run of a restore says when the protected list keeps the copy of a
  partly removed folder.

## 0.2.35, 2026-12-31

- A program's folders are looked into before they are listed, wherever they
  lie, also when the program is already gone or its entry names no install
  folder. One that may hold files of your own is not removed by default, and
  the file is named.
- A folder where a program only keeps its data is no longer removed by default
  when it holds documents, photos, drawings, sound, films or archives.
- A program of another name in a program's folder is pointed out before the
  folder goes. `oxidize clean --orphans` names files that may be your own.
- A program you put into another program's folder no longer makes your files
  there look like part of it.
- `--json` lists every file that may be your own in `own_files_list`.
- Before a program's own uninstaller runs in a folder that may hold files of
  your own, Oxidize says so and names a file.
- For scripts: `clean` ends with exit code 4 when a category named by its flag
  could not be tried, for example `--windows-old` without administrator
  rights, and `cleaned` says why. Before it ended with 0 and said nothing.
- `clean` with a category named by its flag says what keeps its files, such as
  a browser that is running, in the plan, after the cleaning and in the window.
  For scripts: `cleaned` now also lists a named category that held nothing or
  kept everything, so look at `removed` or `freed`, not at an empty list.
- A category whose check stopped counts as failed, and `clean` ends with exit
  code 4 when it was named. It looked like nothing to clean.
- `--keep` waits for a running uninstaller as long as an ordinary uninstall
  does.
- `trace NAME` takes the running process of that name before a file or folder
  called the same in the current folder, and says which it took. With
  `--uninstall` it could pick a program that only held such a folder.
- `trace` says when a process runs where only an administrator can read its
  location, and names the Store app that holds a path. Both looked like
  nothing installed. For scripts: these end with an error, also with `--json`.
- The window blames missing rights for a failed removal only when it lacks
  them.
- After a scan, protected items show that they are kept, and Check all leaves
  them out.
- Clearing usage traces says "kept" where something was found and stays, and
  names an amount only where something went.

## 0.2.34, 2026-12-30

- In Clean up, ticking the row of removed programs' folders shows their list
  also while the protected folders are open. In 0.2.33 the tick chose folders
  for deletion and the protected folders stayed in front of them.

## 0.2.33, 2026-12-30

- Restart as administrator keeps Dry run and Back up before deleting as they
  were ticked. Before, the new window had both off, so a removal meant as a
  preview was a real one.
- While Dry run is on, Remove completely and Run uninstaller say Preview.
- In Clean up, ticking the row of removed programs' folders ticks the ones
  named like a removed program and shows the list. Before, it chose nothing.
- A restored service no longer keeps a mark for deletion from its backup. With
  it, Windows removed the service again at the next restart.
- A service that Windows removes at the next restart is not restored before
  that restart, and the restore says so.
- A registry value comes back also when its whole key is gone.

## 0.2.32, 2026-12-30

- Traces and the Recycle Bin say when a folder or a list could not be read.
  Before, that looked like nothing found.
- A folder in the Recycle Bin that could only be deleted in part is reported
  with what went and what is left.
- An uninstaller named without a folder, such as `RunDll32`, starts only from
  where Windows looks for programs, never from beside Oxidize.
- A scheduled task is no longer listed as left behind when its program is
  written without `.exe`, or when it has more than one action.
- An uninstaller that runs on its own is waited for up to 60 seconds in the
  window and with `--keep`. After that, Oxidize says that it may still be
  running. Before, the wait had no end.
- A dry run no longer counts items that would stay.
- For scripts: `clean --traces --yes` ends with exit code 4 when the list of
  program starts cannot be opened. Before it ended with 0, though nothing was
  cleared.
- When a scan finds only low-confidence items, its hint names `--all`, which
  is needed to remove them. A scan narrowed with `--publisher` keeps that in
  the command it prints.
- When input is not a terminal, the question is printed with the reason why
  the answer is no.
- On the protected list, Remove also shows on the row with the focus, so an
  entry can be taken off with the keyboard. The focus then goes to the field
  above the list, and it stays there after Enter.
- After a question was answered with the keyboard, the focus returns to the
  button that asked it.
- A screen reader reads the name of each fact and the confidence of each
  leftover.

## 0.2.31, 2026-12-30

- A restore that was cut off finishes when you run it again. Before, it said
  that copies it had already put back were missing.
- Restoring a backup with thousands of files takes seconds, where it took
  minutes.
- When a move into a backup is cut off halfway, the backup already names the
  item, so a restore can find it.
- A PATH entry that could not be removed no longer stays listed in the backup.
- A backup this version cannot read is listed with the reason. Before, it
  looked empty.
- Uninstallers start with their arguments exactly as the uninstall entry has
  them, and the plan shows them that way.
- A folder named exactly after a program with a short name counts as that
  program's.
- When one program is installed inside another one's folder, a folder name no
  longer decides which of the two is meant.
- Oxidize keeps waiting for what an uninstaller started, also after the
  uninstaller itself has ended.
- A very long uninstall line no longer makes the program hang.

## 0.2.30, 2026-12-30

- A program with a shortcut or another file among its leftovers can be
  uninstalled again while your protected list has entries. Before, Oxidize
  tried to look inside the file and did not start the uninstaller.
- A folder in your temp folder that shares one word with a longer program name
  and carries a short word of its own, such as `hours-pf`, no longer counts as
  that program's. Before, it was listed as a leftover, and it kept the
  uninstaller from starting when it was on the protected list.
- A Documents folder, or another of your own folders, that you moved to a path
  with a percent sign is kept like any other.
- Uninstall commands with doubled or empty quotes around the program are read
  correctly.
- A word in brackets in a program's name is no longer read as one with the word
  before it.

## 0.2.29, 2026-12-29

- When your temp folder lies inside the one of Windows, a running program now
  keeps only its own folder there. Before, it kept everything in it from the
  clean-up.
- A backup that holds a folder and another one inside it is restored whole and
  then listed as restored. A backup that got stuck on this earlier comes free
  when you restore it once more.
- The plan and the dry run no longer say that a folder or registry key will be
  left empty when something in it stays.
- The protected list takes folder names with percent signs in two places, such
  as `D:\100% done\50% off`.
- For a game whose folder is gone, Oxidize names the folder it looked in.
  Before, it said that none was recorded.
- An install date that does not exist, such as 30 February, is no longer shown.
- Screen readers now read the names of the search field and of the field for
  protected folders.
- For scripts and assistants: a Store app counts as removed by Windows only
  when it is gone, and `error_chain` keeps both reasons when a batch ends
  early.

## 0.2.28, 2026-12-28

- New backups carry no date: they are named after the program, with a number
  that is never used again. The list still shows the newest first. The questions
  before a restore and before deleting a backup name the program. Backups you
  already have keep their names and dates, and are listed and restored as before.
- When device management, not a group policy, moves the Delivery Optimization
  cache, the protected list now keeps it at that place too.

## 0.2.27, 2026-12-27

- The two clean-ups that Windows does itself, the component store and the
  Delivery Optimization cache, now follow the protected list. An entry on either
  folder keeps it, also when it is added while the clean runs. When a policy
  moves the Delivery Optimization cache, the entry counts at the new place. If
  the policy names only a drive, an entry there for one of the cache's usual
  folders keeps it; if its value cannot be read, any entry of yours does.
- A file or folder that cannot be looked at, as on a drive that has dropped out,
  no longer counts as gone. A restore and a backup stop and name it, and the
  Recycle Bin keeps the item and lists it as unreadable.
- A restore refuses an item whose folder in the backup is a link to another
  place, also when that place is not there.

## 0.2.26, 2026-12-27

- A service of Windows with a file of its own in the Windows folder is no
  longer listed for a program with a similar name: Oxidize leaves out every
  service there whose file says that Microsoft made it. A program's own service
  that Windows runs for it, through `cmd.exe`, PowerShell or another script
  host, is still listed.
- When the folder of a program is not where its entry says, Oxidize names that
  folder before anything goes, as you may have moved the program: in the plan
  and the dry run in the terminal, also with `--yes`, in the window's question
  and in the assistant server's plan.
- When a program's uninstaller cannot start, the assistant server's plan says
  why and lists nothing to go. It listed items before and stopped when the plan
  was carried out. The program's windows are no longer closed first either.

## 0.2.25, 2026-12-27

- When a program needs its own uninstaller and that fails, its file is gone or
  Windows Installer no longer has what it needs, the run no longer ends there.
  Oxidize says which of these it is and lists what the program has on the PC,
  with the usual confidence. A question of its own asks before anything goes;
  `--yes` and `--json` never answer it. A program with no uninstall command
  counts as one whose uninstaller is missing.
- A program that is still there after that stays in the list of installed
  programs. An entry whose program is gone is shown as such and can be removed
  alone. A program on a drive that is not connected, or whose folder no entry
  names, counts as still there, and nothing of it is removed this way.
- A game that its store's launcher uninstalls can be removed without that
  launcher when the game's folder is gone or the launcher is missing or does
  not start. For a game whose folder is gone the launcher is no longer opened.
- A program installed for you alone whose folder is on a drive that is not
  connected keeps its entry and its settings. The run, its dry run, the window
  and the assistant server say so and remove nothing.
- A program installed for you alone runs its own uninstaller when its entry
  records no folder, or when it is a launcher's game that is not in its folder.
  Oxidize cannot tell where such a program is, so it counts as still there: if
  the uninstaller cannot start, neither its entry nor its data goes unasked.
- A package that only gives a program its place in Windows, as for an entry in
  the right-click menu, can be removed once that program is gone: its folder is
  not there and no installed program claims the package. Where that cannot be
  told it stays.
- A folder with the program's exact name in `Common Files` is listed. Other
  programs may use it, so it is Medium.
- A service whose file is in the Windows folder says that the file stays.

## 0.2.24, 2026-12-27

- Oxidize is stricter about what it removes by itself. An item is High only
  when more than its name says that it is the program's, for example that it
  lies in or points into the install folder. What is found by its name alone is
  Medium and waits for you.
- Only the whole name counts. "Inkwell Studio" and "Studio" are no longer taken
  for leftovers of "Quillmark Studio", and a removed launcher no longer claims
  its maker's folder with the games in it. What shares only a part of the name
  is Low, so neither the default nor `--medium` removes it.
- `oxidize clean --yes` no longer takes folders of removed programs, because
  only their name is left to go by. `oxidize clean --orphans --medium --yes`
  takes them.
- A vendor's folder or registry key goes whole only when everything in it is
  known to be the program's. Programs that other accounts of the PC have
  installed count too. When those cannot be read, a place all accounts share
  waits for you.
- A folder whose name another installed program holds, as "Lumen" beside
  "Lumen Viewer", waits for you. A program installed in a folder such as
  `D:\Games` no longer claims other folders with that word in their name.
- An install folder that may hold files of your own is Medium and names the
  first of them, and the program's own uninstaller runs for it. A folder in
  your profile that carries only the program's name and may hold your files is
  Low.
- A folder that holds Documents, another account's profile or the backups is
  never removed.
- Your own documents in a program's data folder no longer go with the rest.
  Office documents, photos, films and sound are named with their number and
  size, and a question of their own asks about them. With `--yes`, `--json`,
  `--all` or an assistant's plan they stay.
- Windows deletes the data folder of a Store app with the app. When it holds
  documents of your own, a terminal asks about them first. Without that yes,
  and with `--yes`, `--json` or an assistant's plan, the app stays.
- The protected list now holds for every removal, not only for cleaning: an
  uninstall, its leftovers, `scan --remove`, `orphans --remove` and an
  assistant's plan. A program's own uninstaller does not start when one of its
  folders holds a listed entry or cannot be looked through. For a game that
  means the whole folder of its launcher.
- A protected list that cannot be read, or a line in it that names no folder,
  stops every removal and every cleaning, and the message names it. Before,
  such a line was passed over.
- Run from a remote shell, as SYSTEM or without a desktop, Oxidize cannot tell
  whose protected list holds, so it removes and cleans nothing there.
- Only what was on the list you saw goes. What shows up after the program's
  own uninstaller stays and is named, with the command that removes it. In the
  window, Remove completely shows the list in its question.
- Right before an item goes, Oxidize looks once more whose it is. One that
  another program has moved into since stays.
- A dry run and the question before a removal also name the folders and keys
  that go because they end up empty. A dry run says when the protected list
  would stop the removal.
- When you remove several programs at once, a protected folder that is gone or
  an uninstaller that is still running stops the rest, and the programs that
  were not started are named.
- An uninstall command whose program cannot be told for certain is not
  started.
- Run as administrator with another account's password, Oxidize covers only
  what belongs to the whole PC and says so.
- A file or folder that may not be read no longer counts as missing.
- `orphans` leaves an entry of the whole PC alone when it names a folder that
  each account has for itself.
- A restore no longer replaces what has changed since the backup. It names a
  value, key or task that is different now, and in a terminal it asks about
  each one; `--yes` replaces none. A folder that was only partly removed gets
  back what it lacks, and files in it that are different now stay.
- Restore refuses more spellings of a path that lead into this PC's own
  protected folders through a share.
- Crash dumps and error reports go only after 7 days without a change, as
  temporary files do. A folder in Temp that a program runs from stays whole.
- `--skip-dumps-of` with a name that fits no dump keeps them all.
- `Windows.old` now says that it can hold the only copy of a person's
  documents, and how many files it found there.
- Two entries that share an id, one per user and one per machine, are no
  longer mixed up. `HKCU\ID`, `HKLM\ID` and `HKLM\WOW6432Node\ID` pick one.
- **For scripts:** an uninstaller still running when the wait runs out ends
  with exit code 1, no longer 3, and nothing more is removed.
- **For scripts:** `clean --delete-dead` is still accepted but deletes nothing
  by itself any more, and says so.
- **For scripts:** the JSON has new fields: `qualified_id` in `list`,
  `would_stop`, `would_empty_folders`, `would_empty_keys`, `unseen` and
  `machine_only` in an uninstall, `documents`, `emptied_folders` and
  `emptied_keys` in a removal, and `untouched` for several programs.

## 0.2.23, 2026-12-09

- A process with no window that runs from the program's own install folder
  no longer stops `oxidize uninstall`. The plan names it before the
  question, and once the removal is confirmed, by the prompt or `--yes`, it
  is ended by its id. A dry run lists it in `would_end`, and a run lists it
  in `closed` as `ended`. Any other process that stays still stops the
  removal before anything runs, and the window and the MCP server stop on
  every one as before.
- A scan of a second build of a program, such as its beta, now keeps the
  main build's items when the second build is a Store app, and also for a
  folder that sits directly in a scanned root. The main build counts even
  when it was registered under the vendor's name with no publisher.
- Install folders and protected folders are compared the way Windows reads
  a path: trailing dots and spaces, the `\\?\` prefixes, short 8.3 names and
  a local folder named through an admin share all lead to the same folder.
- The program's own uninstaller runs when its recorded install folder would
  otherwise stay, and a missing uninstaller is found before the program is
  closed.
- A vendor folder that holds another product, and a folder whose name has
  words beyond the program's name, are listed at Medium. A folder another
  program records as its install folder is left alone, and a hidden
  component matches only by its exact id or name.
- Firewall rules that share a name stay apart by their rule id, and their
  profiles are shown.
- Restoring a backup a second time asks first, a restored backup is shown as
  it is after the restore, and a restored Path entry goes back to its place.
- Errors read as one plain sentence, failed items carry the words Windows
  gave, and JSON errors keep the sentence and the cause apart.
- The window shows a message when it cannot start, names each checkbox for
  screen readers, and shows a declined elevation in the status line.
- Flags that only act together with another flag are refused without it,
  and a scan by name refuses a name with no word to search by.

## 0.2.22, 2026-11-13

- A folder named like the program inside another program's folder, such as
  a plugin folder, stays that program's while it is there, and so do the
  files in it and the registry values that point at them.
- A scan of a second build of a program, such as its beta, no longer lists
  the main build's folder or registry key inside the vendor's folder, as
  long as the main build is installed too.

## 0.2.21, 2026-11-12

- Removals keep no backup unless you ask for one. Turn on Back up before
  deleting in the window, add `--backup` on the command line, or have an
  assistant make its plan with `backup` set to true, and everything removed
  is backed up first, as before. Without a backup a removal is permanent,
  and the window, a dry run and the assistant's plan say so before anything
  goes. `--no-backup` is still accepted and changes nothing.
- A file or folder that is still there in another program's folder stays
  that program's, even when it is named like the program being removed. A
  vendor key with a value that points at one stays too, and only the
  program's own subkeys go.
- Windows' records of a program folder that is already gone are found when
  that folder sat inside a vendor's folder, such as
  `%LOCALAPPDATA%\<vendor>\<program>`.

## 0.2.20, 2026-11-11

- A program's own registry key now goes whole only when nothing of another
  program's is in it. A browser's key that holds native messaging hosts
  other programs registered keeps them, and only what is the browser's goes.
- A registry key matches a program only by the program's own name, or by a
  name its install folders carry. A longer name made from it, such as a test
  build's, is another product's and stays.
- A file in another program's folder is that program's, even when it is
  named like the program's own or has its name in it. Firewall rules,
  services, tasks, autostart values, sound device choices and other records
  that point there stay.

## 0.2.19, 2026-11-11

- A vendor's registry key now goes whole only when everything in it goes
  with the program. When it also holds the settings of another of the
  vendor's products, such as a test build of its browser, the key stays and
  only the program's own subkeys go, whether that product is installed or
  not.

## 0.2.18, 2026-11-10

- Start's records of a program folder that was already gone before the
  scan now go too, when the missing path names the product. Before, only
  the records of folders the scan itself removed were found, so a program
  whose uninstaller had taken its folder left them behind.

## 0.2.17, 2026-11-10

- Once a program is gone, the records Windows keeps under its app id go
  too: notification settings, the Start menu record and taskbar usage. An
  app id is taken only when it carries both the product's and the vendor's
  name, such as `com.vendor.product`. These records had stayed behind after
  every uninstall.
- A COM class goes when every server it lists is a file of the program,
  such as the class a program registers so its notifications can start it.
  A class with a server that is still there stays.

## 0.2.16, 2026-11-10

- The vendor's key under `HKCU\Software` no longer goes whole when other
  programs registered themselves in it, such as the native messaging hosts
  a browser keeps for other programs, or when a value in it names another
  program's file that is still there. Only the subkeys that go with the
  program are taken and the rest stays. Before, removing one product could
  take a browser's key along with the hosts of other programs inside it.
- Scheduled tasks and autostart values that start a file in a folder the
  scan removes go with that folder, whatever they are called. An updater's
  task and its autostart value had stayed behind while the folder they
  start from was removed.

## 0.2.15, 2026-11-06

- The scan looks for a program's settings in the user's folder and in its
  `.config` folder, by the exact name. A dot folder, a folder inside
  `.config` or a settings file such as `name.json` counts as high confidence,
  and as medium when the name or the vendor is shared with other programs. A
  plain folder of that name in the user's folder is always medium. These
  stayed behind before, while the report said nothing was left.

## 0.2.14, 2026-11-03

- `--silent` gives `/S` to any uninstall command whose file carries the
  stamp read since 0.2.13, also when the stamp marks the file as an
  installer. Some programs register such an installer as their uninstaller,
  and without the switch it ran its wizard unseen and left the program
  installed. Only a stamp on the 512-byte grid counts, as before.

## 0.2.13, 2026-11-03

- `--silent` gives `/S` to an uninstaller from another widely used install
  system when the program records no quiet command. It is known by the
  stamp that system writes into the file, never by its name, and an
  installer of that kind, whose stamp lacks the uninstall flag, gets no
  switch. The wait afterwards also follows the copy of itself such an
  uninstaller runs from the temp folder.
- `clean --delete-dead` deletes the chosen unclaimed folders that are proven
  dead outright, each checked again right before it goes and taken whole or
  not at all. One that came alive goes into the backup instead.
- `clean --build-output` cleans stale build output in the profile: folders a
  build tool marked as its cache, beside a project file or ignored by git,
  untouched for 30 days and not in use. It is looked for only when named,
  and in the window only once its row is ticked.
- `clean --dump` cleans only the dumps named, and `--skip-dumps-of` leaves
  one program's dumps.
- Warnings and errors are coloured by whether stderr itself is a terminal.
- An unquoted uninstall command takes its program from disk before an exe
  named in its arguments, and a traced path has its `..` parts resolved
  before install folders are matched.

## 0.2.12, 2026-10-30

- A git repository in a temp folder stays whole, however old its files are.
  A folder with a `.git` folder or file, or a bare repository, is never
  entered, so a clean no longer takes old files out of a checkout and
  leaves it broken. It is counted in `kept` with the code `repository`.
- A clean refuses to start while the protected list cannot be read, and the
  list refuses entries that are not full paths.
- A temp folder inside Windows' own is counted once.
- A folder whose move into the backup stopped halfway is taken back whole,
  and a restore puts back what such a move took. A dry restore counts only
  what it would put back. Clearing backups goes on past one that cannot be
  deleted, and an empty backup name is refused.
- The 32-bit view of a shared registry key counts as shared, a program's
  icon entry is matched by its whole path, and a shortcut's path is read in
  the system code page.
- A process that stays is named before an uninstaller that never ran, a
  missing uninstaller file is named in plain words, and a dry run checks
  the registration the way the removal does.
- `--elevate` prints the output of `list` and `protect` again.
- In the window, every widget Tab reaches shows its focus, counts of one
  say "1 item", and grey text and the dry run badge read on their fills.

## 0.2.11, 2026-10-29

- A process is never ended. Each one that runs from the program's folders,
  or from a Store app's, is asked to close its windows. One that is still
  running three seconds later, or has no window to be asked through, is
  left running, and the removal stops before the uninstaller or anything
  else runs, with one sentence naming it. A dry run lists those without a
  window in `would_stay`, and a run lists them in `closed` as `running`.
- The window's questions for Remove completely and Run uninstaller say that
  what a program's own uninstaller removes is not backed up, and so does
  the tip of the backup setting.

## 0.2.10, 2026-10-28

- Before a Store app is removed, whatever runs from its install folder is
  closed the way a program's processes are: its windows are asked to close
  first. A helper with no window is ended and named. A dry run lists what
  it would close, and nothing is closed for an app that may not go.
- The vendor's key and folders stay while a Store app of the same vendor is
  installed, so removing the vendor's program first no longer takes what the
  app still uses. When Windows cannot list the Store apps, no vendor counts
  as alone.
- Leftovers are kept while a program's uninstaller is still running when
  the wait ends, whatever the registry already says.
- In the window, Undo stays a dry run when dry run is on, and Undo stays
  available after a restore where some items failed.
- A clean counts what it really freed: Windows.old only once the folder is
  gone, Delivery Optimization files only when the cache could be read and
  the file is gone afterwards, and a Recycle Bin item whose entry stays as
  kept.

## 0.2.9, 2026-10-24

- `oxidize protect` prints the protected list, and `oxidize protect --check
  <path>` says whether a path is kept out of every clean and which entry
  keeps it. With `--json`, a clean plan and a clean run carry a `summary` of
  bytes and items per category, with what the protected list kept.
- A service Windows only marks for deletion is listed as going at the next
  restart.
- When Windows refuses to remove a service or a scheduled task, the result
  says so in one sentence. What `sc` or `schtasks` printed goes to the
  window's log, or to standard error on the command line. Both tools now
  start without a console window.
- Messages from `sc`, `schtasks`, DISM, PowerShell and installer removal
  events are read in the code page they were written in, so accented text
  comes through intact.
- The window runs on eframe 0.37, with copy and paste still on the Windows
  clipboard.

## 0.2.8, 2026-10-20

- A removal never takes the folders Windows keeps for the user (Downloads,
  Saved Games, the cloud folder, the desktops and the rest), wherever they
  really are, and a folder in Downloads or on a desktop that a removal
  empties stays.
- Restore puts a copy back only from its own backup and only to where it
  came from, and clears the backup's emptied folders after a whole restore.
- A registry path with an empty part, or a key every program shares, is
  never deleted.
- `oxidize mcp` refuses `--dry-run`, `--yes` and `--no-backup` instead of
  ignoring them. It waits for an uninstaller to finish, up to 30 minutes, and
  says so when one still runs.
- A restore imports a registry export only into the key it was taken from.
- A restore dry run refuses a copy whose place is taken, as the real run
  does.
- A file named like the program's but elsewhere, or anything in a recorded
  install folder whose name says nothing about the program, counts at
  Medium only. An install folder must name a drive and a root.
- An unquoted command line with spaces is read the way Windows reads it, so
  a working autostart is no longer taken for a dangling one.
- A file on a drive that is not plugged in counts as there, not gone; one
  vendor name starts another only at a word.
- Clean up asks again right before it cleans whether a browser runs, deletes
  a file only while its path still leads where the analysis found it, and
  reads a protected list saved with a byte order mark.
- The window runs one thing at a time, waits for running work before it
  closes, reports a removal as it ran, keeps the last result in the status
  line, and keeps a removal's Undo when another backup is restored. Clean up
  says Cleaning while it cleans and what it freed afterwards, shows an undone
  cleaning as freeing nothing, and offers no cleaning with every folder
  unticked.
- Clean up walks a temp folder only when it really is one. Without TMP and
  TEMP, Windows names the profile as the temp folder; a profile, a drive, a
  folder Windows keeps or anything holding one is left alone, with a note
  saying why. A folder named by the environment counts only as a full path,
  and the Windows folder is the one Windows names.

## 0.2.7, 2026-10-17

- Oxidize's own folder, which holds its backups, is never taken for a leftover
  or for a folder no program claims, so a clean-up can no longer move the
  backups.
- A calmer window: plain tabs, the settings in one Options menu, a dry run
  shown in the top bar, no size bars, and a quiet selected row.
- Clean up shows what it would free and its one action at the top. Files and
  Clean slate are two views, and beside the list each category says what it
  would free, what cleans it and whether it can be undone. The protected
  folders open when you ask for them.
- On a screen taller than it is wide, the details sit under the list.
- Ctrl+F searches the program list, and a search that finds nothing says what
  it looked for.
- A confirmation's button says what it does, and is red when it cannot be
  undone.
- An empty name is refused instead of matching every program, and what could
  not be read is counted in items.

## 0.2.6, 2026-10-17

- A Clean up tab and `oxidize clean` clear temporary files, crash dumps, the
  Recycle Bin, browser caches, Windows' component store, the Delivery
  Optimization cache, an old Windows installation and folders of removed
  programs. Folders you protect, recent files and a running browser are left
  alone.
- Clean slate on the Clean up tab and `oxidize clean --traces` clear the
  lists of recently used files and programs: recent items, jump lists, the
  Run, search and Open and Save history, launch counts, the thumbnail cache
  and the clipboard history. The files they point to stay, and so do pinned
  items.
- A complete removal also removes Windows' own records of the program's
  files: tray icons, per-app sound settings, Start tiles, shortcut history,
  and the compatibility and name caches. One more pass catches what only
  shows after the removal.
- A removed program's publisher is found in its backup or in Windows' cached
  names, so a scan by name still finds the vendor's folders.
- The Windows account name no longer counts as part of a product's name.
- A dry run counts nothing as already gone and scans once, and a shortcut
  inside a removed folder is listed once.
- The program count and total size sit beside the filters; the size bar is
  gone.
- The Store apps list loads about four times faster.
- A backup that was put back in full is listed as restored.

## 0.2.5, 2026-10-11

- The window opens on an overview: how many programs are installed, their
  total size and a bar of the eight biggest. Hovering a part names the
  program and its size, clicking it selects the program.
- The programs are a table with name, publisher, size, install date and
  source. A click on a header sorts by it, a second click reverses the order;
  Sort by size is gone. Search takes several words and covers name and
  publisher. The arrow keys and Page Up/Down move the selection, also while
  typing. Quick filters show programs of 1 GB or more, those installed in the
  last 30 days and those installed for the current user alone.
- The selected program's details sit on the right, with Remove completely as
  the main button. A scan's results are grouped by kind (files and folders,
  shortcuts, registry, link and file types, services, tasks, PATH entries,
  firewall rules), each with its count and size, and fold away.
- The settings share one row with Refresh, the log opens from the status
  line, and Escape cancels the question before a removal. Light and dark
  both get Oxidize's copper and verdigris.

## 0.2.4, 2026-10-11

- The window finds icons for more programs: the icon Windows Installer keeps
  for a product whose entry names none, the main executable in a `bin` folder
  or a folder named after the program when the install folder has none, and
  the one in the folder of the uninstaller or of a missing icon file. Icon
  paths in quotes, with variables or followed by arguments are read too.

## 0.2.3, 2026-10-10

- `oxidize uninstall <program> --yes` removes a program completely in one go:
  it closes what runs from the program's folders, runs the program's own
  uninstaller only when Oxidize cannot remove everything itself, removes the
  leftovers with a backup and scans again to say `Nothing left.` or what is
  still there.
- A program installed for the current user alone, with nothing machine-wide,
  is removed without its own uninstaller. `--use-uninstaller` always runs it.
- Uninstallers named `unins000.exe` run with their silent switches when no quiet
  command was recorded.
- A scan reads the installed programs, services and tasks once and runs its
  registry, file and system parts at the same time.
- New leftovers: link types and file types whose command runs from the
  program's folder, open-with entries, shortcuts by where they lead, folders
  in the user's temp folder, other uninstall entries left pointing into the
  program's folder, and the vendor's key under `HKCU\Software` when nothing
  else of theirs is installed.
- A program that installs each build in a folder below the vendor's
  (`Vendor\Versions\version-<id>`) is removed whole when nothing else of the
  vendor's is installed: its build folder, the vendor's folder around it, the
  vendor's folders in AppData, the temp folder and the Start menu, its keys
  under `SOFTWARE`, and the shortcuts and link types of the vendor's other
  products that lead into what goes. The vendor's word must be in the
  program's name or publisher and carried by at least two of its name,
  publisher, folders, uninstall key and uninstaller. A vendor's folder that a
  service or task runs from is listed at medium, and one on the desktop is
  left alone.
- A link type's permission to open without asking (`ProtocolExecute`, for the
  user and the machine in both views) goes with its handler when no other
  handler of the link type stays, at the handler's level. With the handler
  already gone it goes when the link type is named after the program. Web,
  mail and Windows' own link types keep theirs.
- A folder in the Start menu can be a leftover, never one of Windows' own;
  folders named after the product that hold a longer namesake are kept only
  while another installed program carries the name; shortcuts to a missing
  file on a drive that is there, whose path names the product, are leftovers
  too.
- `oxidize uninstall --json` lists the items below the chosen level in `kept`.
- The MCP server and the window close a program's running copies first and
  say whether anything is left. The window has a "Remove completely" button
  and an Undo.
