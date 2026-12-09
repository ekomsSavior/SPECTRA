# Read-only Windows crash inspection

Crash inspector brings captured Windows process state into SPECTRA without starting the program or an emulator. Open it from the sidebar, Debugger lab, or Training ground. Opening a `.dmp`/`.mdmp` through the main file picker routes here too. A snapshot remains independent of the executable investigation.

## Follow one question through the snapshot

1. Open a Windows MDMP minidump. Confirm its SHA-256, architecture, exception and capture inventory. Some snapshots have no exception; this does not make them invalid.
2. Select a thread. The exception context is preferred for the recorded faulting thread when it contains control state. Expand **Captured registers** to see the groups actually marked captured. Missing control registers are not inferred from zero-filled fields.
3. Inspect **Call-stack evidence**. Frame zero is a captured instruction pointer. Later rows are bounded frame-pointer-chain candidates, explicitly labeled. A candidate return address is not proof that the caller ran. The stopping reason tells you when data, layout or a bound prevents continuing.
4. Select a recorded module and add its native PDB. The dump's RSDS GUID and age must both match the PDB information stream. DBI age, machine and section bounds are checked too. Filename similarity never establishes a match. PDB identity is a compatibility check, not authenticity verification.
5. Search symbols and follow an address into captured memory. `symbol+offset` means the nearest preceding public/data symbol in that section; function extent is not established. Without a matched PDB, labels remain `module+RVA`. Overlapping modules remain ambiguous.
6. Choose a structure/union from the matched PDB and click **Inspect structure**. Scalar fields, pointers and supported bitfields are decoded from captured bytes. Arrays and nested aggregates show their captured byte extent without recursive expansion. This is a layout applied at your chosen address, not evidence of the object's identity. Follow a pointer to inspect its target; the previous typed view clears to prevent stale-address confusion.
7. Export the inspection report before closing. It includes dump/PDB hashes, identities, exception/context data, module and capture inventories, and the first 128 thread-stack observations. It excludes original dump/PDB bytes and arbitrary memory-view contents. It is not a restorable workspace, replay trace, or complete execution recording.

## What the reader supports

| Input | Implemented scope |
| --- | --- |
| Minidump | MDMP version `0xA793`; SystemInfo, ThreadList, ModuleList, Exception, MemoryList, Memory64List, MemoryInfoList. Other streams are listed without decoding. |
| Contexts | Windows x86, x64 and ARM64 control/integer groups when the architecture and capture flags agree. Exception-only contexts can be inspected without a thread stack descriptor. |
| Addresses | Exact unsigned 64-bit values. File offsets and RVAs remain distinct from virtual addresses. Captured memory ranges preserve their offsets in the dump. |
| Memory | Byte views and analyst-selected little-endian uint8/16/32/64 interpretations. Missing bytes are `??`. Conflicting overlapping captures remain unavailable/ambiguous. Identical overlapping captures can be read. Declared committed memory does not supply bytes. |
| Native PDB | MSF 7, VC70 information stream, V70 DBI, V80 TPI; section mapping, public/data symbols, basic structures/classes/unions and field-list continuations; primitive scalars, qualifiers, ordinary 32/64-bit pointers, arrays, enums as underlying values, supported bitfields. Unsupported fields stop the layout walk with an explicit partial-result message. |
| Stacks | Captured context plus an increasing, aligned frame-pointer chain inside the recorded thread stack. Up to 64 frames. **No x64 unwind-metadata walk is implemented.** Optimized code, omitted frame pointers and damaged stacks commonly defeat this fallback. |

Not supported: kernel PAGE dumps, Linux ELF cores, WOW64 secondary contexts, portable .NET/legacy PDBs, OMAP remapping, automatic symbol-server downloads, source/line lookup, locals and optimized variable locations, C++ inheritance/vtable recovery, general stack unwinding, CLR heap analysis, live process attachment or a Windows OS runtime. A missing stream or field is reported; it is not invented.

## Resource and lifecycle limits

- Dump: 64 MiB. Each PDB: 32 MiB, combined input budget 64 MiB. These are **file-size limits**, not claims about total browser memory. Parsed objects, copied streams, UI state and worker overhead need additional memory.
- 1,024 streams; 4,096 modules/threads; 32,768 captured ranges/memory-info entries; 2 MiB decoded unique module-name input. A memory read covers at most 4,096 bytes and admits at most 1,024 overlapping ranges.
- PDB directory 4 MiB, 16,384 streams, 200,000 symbol records, 100,000 type records. Layout selector shows at most 2,000 admitted structures/unions, each no larger than 4,096 bytes. Field walks stop at 256 fields or 16 continuations. Search shows the first 200 hits.
- Parsing happens in a dedicated worker. A request exceeding 20 seconds terminates the worker and closes the snapshot. Close/replacement cancels pending work and releases references to the previous bytes and symbols. It is not a secure-memory erasure guarantee.
- No snapshot autosave, project inclusion or evidence-bundle inclusion yet. Reloading or closing loses this inspection. Exported reports can contain private names, paths, addresses and register values; review them before sharing. Nothing is uploaded by this workflow.
- The browser UI has touch-size controls, keyboard-operable selectors and scrollable labeled tables. Desktop narrow-viewport checks do not establish physical iPad performance or VoiceOver coverage; that remains device validation.

## Benign demo

Choose **Load benign crash demo**, then **Match demo PDB**. The small PE/PDB was compiled from `fixtures/crash/training.c` with LLVM. Registers, stack and access violation are **synthetic teaching data**, not an actual Windows crash capture. Search `packet`, follow its data address, select `Packet`, and inspect: `length = 4`, `status = 7`, `payload -> "LAB"`. Reading `0x20` shows unavailable memory. This teaches why an access-violation address and an available pointer are different kinds of evidence.

The fixture includes source, a reproducible generator, hashes, and independent `llvm-pdbutil` reference output. Tests compare parser results with that reference and cover mismatches, truncation, architecture flags, large addresses, overlaps, missing capture data, type boundaries, worker isolation and report provenance. No fixture or sample code is executed by the crash inspector.

## Next work

An unchanged LLVM LLDB Windows x86 minidump also passes parser regression. Broader real Windows captures remain necessary. Prioritize verified x64 `.pdata`/`.xdata` unwinding against real Windows-produced dumps, then x86/WOW64 and ARM64 unwind coverage. Add source/line and optimized-local support only with explicit location validity. Other follow-ups: a reviewed module/PDB inventory importer, named typed-memory bookmarks, selective crash evidence bundles, lazy/paged PDB streams for larger symbols, physical iPad/VoiceOver checks, and opt-in symbol retrieval that first shows the exact identity/request and privacy implications.

## Format references

- [Microsoft minidump API and structures](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/)
- [Microsoft stream types](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ne-minidumpapiset-minidump_stream_type)
- [LLVM MSF container](https://llvm.org/docs/PDB/MsfFile.html), [PDB information stream](https://llvm.org/docs/PDB/PdbStream.html), [DBI stream](https://llvm.org/docs/PDB/DbiStream.html), [TPI stream](https://llvm.org/docs/PDB/TpiStream.html), [CodeView symbols](https://llvm.org/docs/PDB/CodeViewSymbols.html)
- [Microsoft x64 exception handling and unwind metadata](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)

This reader is original SPECTRA code implementing documented file structures. It does not include WinDbg or Microsoft debugger binaries.
