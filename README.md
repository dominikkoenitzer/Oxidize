# Oxidize

Oxidize uninstalls Windows programs and removes what they leave behind, such
as registry keys, folders and scheduled tasks. Remove completely shows you what
Oxidize would take before anything goes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/img/hero-dark-1440.webp">
  <img src="site/img/hero-light-1440.webp" width="720" alt="Oxidize with Quillmark selected and the seven items that belong to it, grouped by kind, each with how sure Oxidize is and why">
</picture>

A removal is permanent. For a way back, turn on Back up before deleting in the
Options menu first; Undo then puts back what Oxidize removed, but not what the
program's own uninstaller took. Oxidize itself never goes online.

## Start

1. [Download Oxidize](https://portfolio-izanagi.vercel.app/projects/oxidize)
   and double-click it. There is nothing to install. It is not signed, so
   Windows may say "Windows protected your PC": click More info, then Run
   anyway.
2. For a program installed for all users, click Restart as administrator
   first. Your settings for Dry run and backups stay.
3. In Options, turn on Dry run. Select a program, click Preview complete
   removal, and click it once more under the list. Nothing changes.
4. If the list is right, turn Dry run off, turn on Back up before deleting if
   you want a way back, and click Remove completely again.

You need 64-bit Windows 10 or 11, and administrator rights to remove programs
installed for all users. The command-line version, a zip with both and how to
check a download are under [Other ways to install](docs/install.md).

## What it does

Windows' own uninstall leaves things around: registry keys, folders under
AppData and ProgramData, settings in the user's folder, services, scheduled
tasks, firewall rules, PATH entries that point nowhere. Oxidize closes whatever still runs from the
program's folders, runs its uninstaller when one is needed, then removes the
leftovers that were on the list you saw. A second scan ends the run with
`Nothing left.` or a list of what is still there and why, with the command for
anything that only showed up later. Every leftover is High, Medium or Low.
High needs the program's name and a second proof that it is the program's:
it lies in or points into the install folder, sits under the publisher's
folder or key with the exact name, or names a file of the program. What is
found by its name alone is Medium: listed for you to look at, never taken by
default. So is an install folder that may hold files of your own, and a
vendor's folder with anything in it that is not known to be the program's.
What shares only a part of the program's name is Low, since it may be another
program's. A removal takes High only, unless you add `--medium` or `--all`.
Office documents, photos, films and sound in a data folder never go with the
rest: they are named by themselves and need a yes of their own.
A removal is permanent unless you ask
for a backup: with `--backup`, or Back up before deleting turned on in the
window, everything Oxidize removes is backed up first and can be put back with
one command. A restore leaves what has changed since as it is.

In the window, select a program and click Remove completely; with a backup,
Undo puts back what was removed. From a terminal it is one command:

```
oxidize uninstall "Example Player" --yes
```

```
oxidize list                     installed programs and Store apps
oxidize uninstall <program>      uninstall, then remove the leftovers
oxidize scan <program>           leftovers of a program, installed or not
oxidize orphans                  folders and references nothing owns anymore
oxidize trace <exe or process>   which program does this belong to
oxidize backups                  what earlier removals backed up
oxidize restore <backup>         put a backup back
oxidize clean                    temp files, crash dumps, caches, folders of removed programs
oxidize clean --traces           recent items, jump lists, histories: a clean slate
oxidize protect --check <path>   is this path kept out of every clean and every removal
oxidize mcp                      let an AI assistant use Oxidize
```

`oxidize-gui.exe` is the same engine as a window.

## Clean up

`oxidize clean` looks at what piles up on a PC and changes nothing: temporary
files, crash dumps and error reports, the Recycle Bin, browser caches, the
stores Windows cleans with its own tools, and folders of programs that are
gone. Every size is counted from the files themselves. For each category it
says what would go and what stays, and why: changed in the last 7 days, in
use by a running program, protected, needs administrator rights, the browser
is running. `oxidize clean --yes` then cleans the safe set, which is
temporary files, crash dumps and browser caches. A removed program leaves only
its name to match a folder by, so its folders are Medium and wait for you:
`--orphans --medium` takes them. Every file is checked again right before it goes, and
the run ends with what was freed per category and what stayed.

```
oxidize clean                         what would go, nothing changes
oxidize clean --yes                   clean the safe set
oxidize clean --recycle-bin --yes     only Recycle Bin items deleted 30 or more days ago
```

More in [docs/clean-up.md](docs/clean-up.md).

## Use it with an AI assistant

`oxidize mcp` runs an MCP (Model Context Protocol) server for an assistant on
your PC. It talks to the assistant over stdin and stdout, nothing else, and
runs only while the assistant has it open. It takes no `--dry-run`, `--yes` or
`--backup`: the assistant previews with `plan_removal`, and a plan keeps a
backup only when it is made with one. Add it to the assistant's MCP settings with the full
path to `oxidize.exe`:

```json
{
  "mcpServers": {
    "oxidize": {
      "command": "C:\\Tools\\oxidize.exe",
      "args": ["mcp"]
    }
  }
}
```

More in [docs/mcp.md](docs/mcp.md).

## Update

To update, download the file again and replace the old one. Every release uses
the same file names, so the links here always get the latest version.
The latest version is 0.2.36; [CHANGELOG.md](CHANGELOG.md) lists what each
release changed.

## Build from source

You need Git, Rust 1.95 or newer and the Visual Studio Build Tools with the
Windows SDK. The Build Tools provide the MSVC linker; the SDK provides
`rc.exe`, which `build.rs` needs to embed the icon. On a fresh PC, install them
from PowerShell:

```
winget install --id Git.Git -e
winget install --id Rustlang.Rustup -e
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 --add Microsoft.VisualStudio.Component.Windows11SDK.26100"
```

Open a new terminal so PATH picks up the new tools, then build:

```
rustup default stable
git clone https://github.com/dominikkoenitzer/Oxidize.git
cd Oxidize
cargo build --release --locked
```

The programs end up in `target\release\oxidize.exe` and
`target\release\oxidize-gui.exe`. Both are self-contained: the C runtime is
linked in, so they run on any Windows PC without installing a runtime.

Once you have the clone, `scripts\setup.ps1` does the checking for you. It
looks for rustup, cargo, the MSVC build tools and the Windows SDK and prints
the winget command for anything missing; it installs nothing itself. When
nothing is missing it runs `cargo build --release --locked`. From the
repository root:

```
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
```

Before you send a change, run what CI runs:

```
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --check
```

The engine is a library (`src/lib.rs`); `src/main.rs` and
`src/bin/oxidize-gui.rs` are the two front-ends. Leftovers are only ever
deleted through `safety::remove_leftovers`, the folders of removed programs
that `oxidize clean` finds included. Two other paths delete: the Store-app
removal in `packages.rs`, which Windows carries out and which runs only after
the guard allows it, and the rest of `src/clean`, which deletes temporary
files, crash dumps, browser caches and Recycle Bin items directly, each
checked again right before it goes, and clears Windows' lists of recent use
for `--traces`. None of those can be put back. The MCP server in `src/mcp.rs`
reads through one trait and removes through another, `Remove`, implemented in
`src/mcp/machine.rs`, which only `apply_removal_plan` holds.

## Docs

- [docs/cli.md](docs/cli.md): every command and flag, exit codes, JSON output and what gets checked
- [docs/clean-up.md](docs/clean-up.md): every clean up category and what stays
- [docs/mcp.md](docs/mcp.md): what an AI assistant can and cannot do
- [docs/install.md](docs/install.md): other ways to install, your data, backups and removal

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as
described in [SECURITY.md](SECURITY.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE).
