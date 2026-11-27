# The update panel is one line and one button per step

Decided by: Bolin Chen (maintainer, @bolichen97)
Date: 2026-11-26

## Decision

The update panel in Settings > About, the update dialog and the update pill show
one short line and one button for each step: available ("Update to vX"),
installing (a progress line), and installed ("vX is installed" with Restart). The
long explanations, the "re-run the installer manually" fold-out and the approval
countdown are gone from that path. A step that still needs the host approval
shows one line, the one command to run, and a Copy button.

## Why

The maintainer ruled it in the same record as the one-click same-channel update
(`docs/decisions/2026-11-26-a-same-channel-signed-update-installs-with-one-click.md`),
which leaves the panel's common path with one step to show at a time.

## Evidence

- The maintainer's ruling, section 3:
  https://github.com/kirodotdev/KiroCrew/issues/43374
