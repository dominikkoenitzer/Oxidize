# The window app

`oxidize-gui.exe` is the file the download page gives. It is one file with no installer: the user double-clicks it. If Windows says it protected the PC, the user clicks More info, then Run anyway.

You cannot drive the window from a terminal. Tell the user what to click, one step at a time, and ask what they see.

## Layout

- Top bar, at the right: Refresh, the Options menu, and "Administrator" or a Restart as administrator button. The Options menu holds the checkboxes "Dry run, change nothing", "Back up before deleting" (off at start), "Uninstall silently where possible" and "Show system components". While Dry run is ticked, the bar says "Dry run: nothing changes". The backup state shows in the question each removal asks. Restart as administrator keeps both ticks, Dry run and Back up before deleting.
- Below it a Search box that filters by name or publisher, the quick filters All, Large (1 GB or more), Recent (installed in the last 30 days) and Per user, and at the right how many programs show and the total size of all installed programs.
- The table of installed programs: name, publisher, size, install date and source. Clicking a header sorts by it, clicking it again reverses the order. The arrow keys and Page Up/Down move the selection, also while the cursor is in Search.
- Right: the selected program's name, version and publisher, the buttons Remove completely, Run uninstaller and Scan for leftovers, its size, install date, scope, registry location and install folder, and below them the result.
- Bottom: a status line, and a Log button that opens the log of what was closed, removed, already gone or failed.
- While something runs (a spinner beside the status line), the buttons, Refresh, the Options menu and the protected folders wait until it is done. Closing the window then waits too, and it closes by itself once the work is finished.
- Beside the name in the top bar, Programs and Clean up switch between the program list and the cleanup.

## Remove a program completely

1. "Back up before deleting" in the Options menu is off at start, so removals are permanent and there is no Undo. Tell the user, and have them tick it when they want a way back. The backup holds what Oxidize removes itself, never what the program's own uninstaller removes.
2. If the program has services, scheduled tasks, firewall rules or files under Program Files or ProgramData, ask the user to click Restart as administrator first and accept the Windows prompt. The window then opens again as administrator. If they typed another account's password there, that window covers only what belongs to the whole PC and says so; their own part needs a second run in a window without administrator rights. Without administrator rights those items fail and the rest go.
3. The user types part of the name into Search and selects the program.
4. Preview: the user opens Options and ticks Dry run, change nothing, then clicks Preview complete removal, as the button reads now, and confirms with the same button in the question. Nothing is closed or removed. The question lists every item that would go at high confidence, and the preview says how many running processes would be closed. Go through the list with the user, then have them untick Dry run.
5. Ask the user to save their work in the program and close it, tray icons included. Each process that runs from its folders is asked to close its windows. Nothing is ended by force: one still running three seconds later, or one without a window, stops the removal before anything is uninstalled, and the status line names it. The user closes it and clicks Remove completely again.
6. The user clicks Remove completely and confirms with Remove completely, which is red when no backup is kept. The window scans first if it has not, and the question lists what goes, also data the program's own uninstaller offers to keep. When the program's folder may hold files of the user's own, the question says so below, as the one for Run uninstaller does: have them move those files first, since the program's own uninstaller may delete them and no backup covers that. Oxidize asks what runs from the program's folders to close and runs its uninstaller with its unattended switches where it has them. A program installed for this user alone, with nothing machine-wide and no files of the user's own in its folder, is removed by Oxidize without its uninstaller. Then Oxidize removes every high-confidence leftover that was listed, backed up first when the box is ticked, and scans again.
7. The result shows "Nothing left." with the number of items removed, or that the program is still registered, or a "Still there:" list. A line counts the lower-confidence items that were kept. Items that were not on the list before stay and are counted: Scan for leftovers shows them. When the user's own documents stay in a data folder, the window then asks about them in a question of its own that lists each one; Cancel leaves them. The log (Log button, bottom right) lists the closed processes, whether the uninstaller ran or was skipped, each item, and `Backup kept: <name>`. Ask the user to note that backup name.
8. Undo puts back everything Oxidize removed in that run, at once and without a further question. What has changed since stays as it is, and the log names it as kept. What the program's own uninstaller removed does not come back. It shows after a removal with a backup, while that program is selected. Clicking Scan for leftovers replaces the result, and the Undo button with it. Later the user runs `oxidize restore "<name>"` with the name from the log.

Remove completely always takes high-confidence items only and ignores Uninstall silently where possible. To choose items one by one, or to take medium or low ones, use the steps below.

## Uninstall step by step

1. Optional: Scan for leftovers shows what belongs to the program now. While it is still installed, the list is its footprint and nothing can be removed.
2. The user clicks Run uninstaller and confirms with Run uninstaller. The program's own uninstaller opens, with its unattended switches if "Uninstall silently where possible" is ticked; the user finishes it. Nothing is closed first, and what the uninstaller removes is not backed up.
3. When the program is gone from the list, Oxidize scans its leftovers by itself. If the status line says the program is still registered, its uninstaller was cancelled or failed: the user runs it again. One that is still running when the wait ends is an error with a sentence of its own: the user finishes it, then clicks Refresh. When the uninstaller failed or its file is missing, the same list opens by itself with the reason above it, also after Remove completely: nothing of it has been removed, and Remove N checked items asks a question of its own before it removes them without the uninstaller. The program stays in the installed list while its folder is there. High-confidence items start ticked. The items are grouped by kind (files and folders, shortcuts, registry, link and file types, services, tasks, PATH entries, firewall rules); each group shows its count and size and folds away. Each row shows a confidence tag (high, medium, low), the path, and the reason and size underneath.
4. Go through the ticked items with the user. Check High, Check all and Uncheck all change the ticks. Untick anything the user is not sure about.
5. The user clicks Remove N checked items and confirms with Remove N items. The log lists each item, then, with a backup, a line `Undo from the command line: oxidize restore "<name>"`. Ask the user to note that backup name.

With Dry run ticked, Run uninstaller reads Preview uninstaller and only logs the command it would run, and the remove button reads Preview removal of N items, asks nothing and changes nothing.

## Clean up

1. The user clicks Clean up in the top bar, then Analyse. The analysis changes nothing and can take a minute. With Restart as administrator first, Windows' own temp folder and dumps, the component store and the Delivery Optimization cache count too.
2. Each category shows its size, what it is, and what stays and why. The safe set is ticked: temporary files, crash dumps and browser caches. The folders of removed programs are never ticked by themselves, as they are Medium at most. They open into a list with a tick, a confidence tag and a reason for each. Ticking their row shows that list and ticks the medium ones, which are named like a removed program; a low one is ticked only by hand, so with nothing but low ones the row takes no tick.
3. Go through the ticks with the user. The Recycle Bin, the component store, the Delivery Optimization cache, the previous Windows installation and stale build output are never ticked by themselves. Build output is looked for only once its row is ticked; until then the row says tick to look. Before the user ticks the previous Windows installation, say that it cannot come back afterwards and can hold the only copy of a person's documents.
4. The user clicks Clean with the size of what is ticked, and confirms with the same button in the question. With Dry run ticked, the button only logs what would be cleaned.
5. The result shows what was freed per category and what stayed. With "Back up before deleting" ticked, folders of removed programs went into a backup, and Undo beside them puts them back. Nothing else comes back.

The panel on the right is the list of protected folders: a folder or file typed into the field and added with Add is never cleaned and never removed, with everything inside it. A program whose folders hold one cannot be uninstalled while it is listed; for a game that means its launcher's whole folder. Remove takes one off the list.

## What the window app does not do

- It lists programs from the Windows uninstall list only. Store apps are not shown.
- It cannot scan a program that is no longer installed, except the one it just removed while that one stays selected.
- It has no trace view, and it shows the dangling references of `orphans` nowhere. The Clean up tab lists the folders no program claims.
- It cannot pick single crash dumps or leave one program's, and with "Back up before deleting" ticked it puts every folder of a removed program into a backup; `oxidize clean` with `--dump` and `--skip-dumps-of` picks dumps, and `--orphans` without `--backup` keeps no backup.
- It cannot list backups. It restores only through Undo, right after Remove completely.

For any of these the user needs `oxidize.exe`, the command line, which is published with every release next to the window app. To undo an earlier removal, the user runs `oxidize restore "<name>"` with the name from the log, as described in [../SKILL.md](../SKILL.md).
