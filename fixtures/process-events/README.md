# Benign process-event fixture

`benign-procmon.csv` is a hand-authored two-row teaching fixture in the English Process Monitor CSV column layout. It contains no real host activity. PID 42 and PID 142 intentionally distinguish exact-ID filtering from substring matching. Import via Debugger lab → Persistent recording → Process Monitor CSV; filter PID 42 to retain only CreateFile. The CSV hash identifies this evidence file, not either named executable. Dates, stacks and process lifetimes are absent.
