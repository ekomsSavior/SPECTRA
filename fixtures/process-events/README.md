# Benign process-event fixture

`benign-procmon.csv` is a hand-authored two-row teaching fixture in the English Process Monitor CSV column layout. It contains no real host activity. PID 42 and PID 142 intentionally distinguish exact-ID filtering from substring matching. Import via Debugger lab → Persistent recording → Process Monitor CSV; filter PID 42 to retain only CreateFile. The CSV hash identifies this evidence file, not either named executable. Dates, stacks and process lifetimes are absent.

## Connected workflow exercise

`workflow.csv` is **hand-authored teaching data**, not a Windows capture and not the output of a compiled program. Load it using **Debugger lab → Persistent recording → Process relationships and activity summary → Load benign process walkthrough**.

Build the inventory. PID 42 opens a configuration file, probes a Registry key and optional DLL, then has an explicitly recorded child interval for PID 84. After that interval exits, a later process reuses PID 84. Selecting an instance filters both PID and observed sequence bounds. Parent links require the additional explicit `Parent PID` column on a `Process Start` row. Ordinary CSV exports may lack it; those parents stay unavailable. No dates or missing stacks are reconstructed.

Filter `file` activity or `NAME NOT FOUND`, select an event and save a question as its note. Clear filters to recover the original rows. Export/import the SPECTRA recording to retain review notes and filters. These analyst additions are stored separately from original CSV columns in the checksummed recording header.

A code address is an analyst hypothesis, bound to the exact sample hash selected when saved. It is not automatically inferred from a path or process name. Follow it only after analyzing the matching sample. **Prepare debugger address** changes the start field only when no session is active. Review architecture, loader, environment, arguments and buffers before initialization. **Export experiment plan** saves the event, provenance, hypothesis and current setup as local JSON; it supplies no execution state.

Reopen a plan with **Open experiment plan**, review the displayed configuration and explicitly apply it to the exact bound sample with no debugger session active. Application changes setup fields only; use preflight and Initialize separately. Plans are limited to 512 KiB. Review headers share the 128 KiB recording-header limit and must fit the original recording byte budget.
