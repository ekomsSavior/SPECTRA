# Browser-run investigations and external process evidence

## Capture a supported run without another program

Open Debugger lab and review the sample’s CPU/format/environment preflight. Initialize only a supported setup, expand **Process events & persistent recording**, choose a byte/instruction budget and select **Start recording** before stepping or running. Stop recording, then choose **Review browser run**. **Export run report** saves a compact JSON summary; **Export recording** retains the underlying ordered records. Save the investigation with its opened recording for later work.

For a benign end-to-end check, load the built-in **Windows model demo**, start recording, run to its modeled exit, and stop recording. The report should include CreateFileA and WriteFile for `c:\spectra-demo.txt`, plus modeled clock/debug-output/exit calls. No Procmon export or host VM is required for this experiment. Real emulator execution of this known byte sequence is different from a synthetic imported CSV/XML example; it still does not validate compatibility with arbitrary Windows applications.

Windows API events retain explicit virtual paths, raw return values, completion/failure/unsupported outcomes and the current model last-error value. Last-error is model state and can be stale after successful APIs; it is not independently an error verdict. Missing-file and missing-module attempts retain their requested paths. Linux open/openat/access/readlink attempts retain virtual paths even on failure; negative syscall return values remain visible. Unsupported behavior stops instead of inventing a successful result.

Recorded model events include the emulator boundary PC and the previous retained instruction when one exists. This is local execution context, **not an unwound call stack**. Previous instructions can be jumps or unrelated analyst-controlled entries; a return address is not adjusted to guess a caller. The full original event stays in the recording. Select **Previous instruction’s original bytes** to follow its event-time mapping into Hex explorer; the exact sample hash must match, a unique file-backed location is required, and runtime bytes may differ from the original file.

Reports include sample/engine identity, CPU/environment, capture start step, status, gaps, record counts, up to 1,000 model events within 1 MiB and 100 unsupported/fault/budget stops within 256 KiB. Extra items are counted as omitted and remain in the original recording. Report construction honors cancellation. Imported SPECTRA recordings are explicitly marked imported/unverified; their claimed origin does not authenticate their creator. The summary is not a project, executable checkpoint or replay file.

Recording begins **after initialization**. Earlier loader/model events are not backfilled, even when the first instruction step is zero. An empty report or successful modeled call does not prove the absence of other behavior. Browser-local models cannot observe unrelated host processes, and they do not supply missing threads, kernel behavior, native dependencies or unimplemented APIs.

Independent real Procmon exports are an acceptance requirement for the separate importer below. They are not required to use SPECTRA’s own supported debugger recordings. A native capture and an emulator run answer different questions; neither should be relabeled as the other.

## External process-event evidence and stack links

The CSV and experimental XML importers run locally and never capture host activity. XML is a bounded in-memory reader (4 MiB input), not a streaming PML parser. Standard English-field procmon/processlist and eventlist shapes are supported. Original source SHA-256 identifies the export, not its executables. Parser budgets appear in the field guide and source.

The XML shape was checked against the primary observational example in [Hexacorn's ProcMon as an API Monitor](https://www.hexacorn.com/blog/2020/04/08/procmon-as-an-api-monitor/) and the basic event layout in [CAPE's parser](https://github.com/kevoreilly/CAPEv2/blob/6610481a37603141a1a65f8d9c68ba1e925d1888/modules/processing/procmon.py). This is an independently written adapter; no third-party parser code or capture is bundled. Microsoft describes captured operation stacks in its [Process Monitor reference](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon).

## Evidence boundaries

Process metadata records precede event records. Event sourceOrdinal preserves export event order. XML ProcessIndex and ParentProcessIndex remain producer claims. FILETIME strings stay exact and are not promoted into inferred event boundaries. Events whose PID contradicts known process metadata are rejected.

Supplied frame addresses, paths, locations and depth are preserved. A unique captured module path/range is only a candidate. Catalogs have no established per-event module lifetime. No missing kernel modules or stacks are guessed.

A local image link requires explicit analyst consent, matching SizeOfImage and a recorded local SHA-256. The capture does not authenticate those bytes. A dedicated read-only worker hashes the actual local image bytes before mapping; it does not initialize a debugger. The link maps exact return VA minus captured base to RVA, then through PE preferred base and file sections. Overlaps, missing bytes, non-executable regions, wrong sizes/hashes and unsafe navigation widths stop navigation. No return-address adjustment or call-site claim is made. Producer-resolved location strings remain separate from independently matched PDB evidence in Crash inspector.

## Fixtures and validation

`fixtures/process-events/stack-workflow.xml` is hand-authored synthetic data using the published XML shape, with a module extent that matches our benign compiler-generated crash fixture. No real Windows host capture or native program execution generated it. Tests cover XML parsing, budget and malformed-input rejection, indices, ASLR mapping, review round trips and unresolved cases. Browser checks use the native DOMParser; Node tests use pinned @xmldom/xmldom as a development-only dependency.

Independent real Procmon exports from multiple versions, physical devices and assistive technology remain acceptance work. Native PML/ETL, full host capture, module lifetime reconstruction and automatic symbol-server retrieval remain out of scope for this reader.
