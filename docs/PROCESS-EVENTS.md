# Process-event evidence and stack links

The CSV and experimental XML importers run locally and never capture host activity. XML is a bounded in-memory reader (4 MiB input), not a streaming PML parser. Standard English-field procmon/processlist and eventlist shapes are supported. Original source SHA-256 identifies the export, not its executables. Parser budgets appear in the field guide and source.

The XML shape was checked against the primary observational example in [Hexacorn's ProcMon as an API Monitor](https://www.hexacorn.com/blog/2020/04/08/procmon-as-an-api-monitor/) and the basic event layout in [CAPE's parser](https://github.com/kevoreilly/CAPEv2/blob/6610481a37603141a1a65f8d9c68ba1e925d1888/modules/processing/procmon.py). This is an independently written adapter; no third-party parser code or capture is bundled. Microsoft describes captured operation stacks in its [Process Monitor reference](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon).

## Evidence boundaries

Process metadata records precede event records. Event sourceOrdinal preserves export event order. XML ProcessIndex and ParentProcessIndex remain producer claims. FILETIME strings stay exact and are not promoted into inferred event boundaries. Events whose PID contradicts known process metadata are rejected.

Supplied frame addresses, paths, locations and depth are preserved. A unique captured module path/range is only a candidate. Catalogs have no established per-event module lifetime. No missing kernel modules or stacks are guessed.

A local image link requires explicit analyst consent, matching SizeOfImage and a recorded local SHA-256. The capture does not authenticate those bytes. A dedicated read-only worker hashes the actual local image bytes before mapping; it does not initialize a debugger. The link maps exact return VA minus captured base to RVA, then through PE preferred base and file sections. Overlaps, missing bytes, non-executable regions, wrong sizes/hashes and unsafe navigation widths stop navigation. No return-address adjustment or call-site claim is made. Producer-resolved location strings remain separate from independently matched PDB evidence in Crash inspector.

## Fixtures and validation

`fixtures/process-events/stack-workflow.xml` is hand-authored synthetic data using the published XML shape, with a module extent that matches our benign compiler-generated crash fixture. No real Windows host capture or native program execution generated it. Tests cover XML parsing, budget and malformed-input rejection, indices, ASLR mapping, review round trips and unresolved cases. Browser checks use the native DOMParser; Node tests use pinned @xmldom/xmldom as a development-only dependency.

Independent real Procmon exports from multiple versions, physical devices and assistive technology remain acceptance work. Native PML/ETL, full host capture, module lifetime reconstruction and automatic symbol-server retrieval remain out of scope for this reader.
