# PC Cleaner

**Why:** a full C: drive with a lot of unknown things on it, and no idea where to start. Show what takes the space, say
what each thing is, and clean or move it without breaking programs or losing settings.

**Where:** a "PC Cleaner" panel at the top of the Shredder tab.

## What it does
- **Check** a chosen drive. Changes nothing. Lists everything of 100 MB and up, in groups: safe to clean, your files,
  programs, program data, not sure, leave alone.
- Each row: what it is, who it seems to belong to, when it last changed, the biggest files inside.
- **Clean:** known junk only (temp files over a day old, crash dumps, error reports, browser and shader caches).
- **Recycle:** the user's own files, to the Recycle Bin. Refused when they wouldn't fit there.
- **Move** to another drive: own files, installed programs, games, program data, unknown folders. A link stays behind.
- **Move back** for everything moved. **Uninstall** goes to the Bloatware tab.

## Rules
- Nothing is ticked beforehand. "Not sure" never comes with advice to remove it.
- The engine decides again right before acting; it never trusts what the page sends.
- Never touched: Windows, ProgramData, Common Files, Microsoft's programs, Store and Xbox apps, browsers and password
  managers' data, other people's accounts, cloud-synced folders, anything with a Windows service or driver in it.
- Moves: only to an internal NTFS drive (own files may go to a USB drive too). Programs must be closed.

## How a move works
1. Write down the move (`moves.json`, admin-only), then check nothing inside is in use.
2. Copy to `X:\PC Shield Moved\` with permissions; compare every file's SHA-256.
3. Rename the original, check it didn't change meanwhile, put the link in place, open it through the link.
4. Only then delete the original. Any failure before this puts everything back.
5. After a crash or power cut the next start finishes or undoes it, depending on the last step written down.

The moved folder keeps the original's permissions. Otherwise a program moved out of Program Files could be changed by
any other program, and private files could be read by other accounts.

## Approaches
- **Copy, check, link, delete (chosen):** works for anything, and can be undone.
- Changing each program's registry paths: never complete; breaks updates and uninstallers.
- Only pointing people at Windows' own Storage page: safe, but doesn't explain unknown folders or cover most of them.

## Not covered
Windows Update leftovers and `Windows.old` (a button opens Windows' own Storage page), duplicate files, registry cleaning.
