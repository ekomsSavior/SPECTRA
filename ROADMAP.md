# SPECTRA community RE roadmap

Current baseline: v0.19 adds read-only Windows minidump inspection, identity-matched native PDB symbols, bounded frame-pointer stack candidates and typed captured-memory views. v0.18 Android reconstruction and v0.17 routine history remain available. The beginner/intermediate books and field guide are published. Physical device results from older releases do not validate new crash-inspection memory use or assistive-technology behavior.

## Analysis foundations

Bounded indirect targets and guarded switch tables; exact library reference/signature packs and import-thunk evidence; saved structure layouts; same-language callee signature propagation; stale reconstruction protection. See docs/ANALYSIS-DEPTH.md for tested scope. General interprocedural dataflow, automatic C++ class recovery and comprehensive vendor signature catalogs remain future work.

Owner and home: Church of Malware, https://spectra.churchofmalware.org/. Public source destination: https://git.churchofmalware.org/ek0mssavi0r/SPECTRA. The app is not being moved to another host.

Authorized scope: the six community workstreams plus ARM/RISC-V/MIPS hardware workflows. The implementations below have explicit limits; they do not claim parity with every IDA/Ghidra workflow or a complete OS/device environment. Deployment and repository publication are recorded separately in release-verification.json.

1. **Saved investigations and debugger controls — implemented and locally tested.** Hash-checked versioned ZIP bundles, original/recovered/dependency/comparison bytes, code names/notes/bookmarks, engine type assumptions, tool/harness settings and replay experiments. Explicit IndexedDB save/resume and opt-in autosave. Over/out, conditions, read/write watchpoints, verified cancellable replay and checkpoint comparison. Full document reload/resume verified in browser. Browser storage eviction still requires portable exports.
2. **Connected analysis — implemented.** Strings → references/callers → assembly/functions → real decompilation and prepared experiments. Address-based renames follow views and native symbols. Engine-applied function signatures and type declarations change Ghidra output. Local variable hypotheses remain labeled annotations; per-variable engine editing and richer indirect-flow/type recovery remain future work.
3. **Hardware workflows — implemented with explicit scope.** Ghidra ARM/Thumb/Cortex/AArch64, RV32/RV64+C and MIPS32/64 profiles; load address/endian/ABI controls, guarded unsupported profiles and lazy large specs. RISC-V disassembly and AArch64 instruction-order correction. Separate bounded integer-routine emulators, tested interworking, system stops, MIPS slot preflight and replay. No FP/SIMD, complete devices, OS/boot or arbitrary CPU-model selection is claimed. v0.9 adds explicit ARM MMIO response recipes.
4. **Binary/function comparison — implemented and tested.** Two local versions; strings/import changes; exact decoded bytes, symbol candidates and shape heuristics separated; ambiguity preserved. Side-by-side assembly and actual reconstructed C verified on a benign +1 patch. Comparisons save the second file and recompute evidence on resume. Managed-semantic diff and stronger cross-architecture matching remain future work.
5. **Thick clients, firmware and optional native debugging — implemented with platform limits.** Exact-identity local managed dependencies, saved setup recipes, AnyCPU/x86/x64 modern/Framework harness templates. Modern runtime/proxy tests pass; Framework 4.8 is compile-tested, Windows execution unverified. ZIP/USTAR/PAX/newc/crc CPIO/gzip extraction is bounded with child provenance; SquashFS unsupported. Experimental Linux/GDB companion includes same-origin pairing UI and tested native controls. Windows/CLR and hardware debugger adapters remain future platform work.
6. **Learning, community and access — implemented; publication tracked separately.** Optional contextual explanations, benign source/compiled exercises, hints/walkthroughs/evidence checks, contribution/export/engine-build documents, complete local assets, source/corresponding-source archives and an offline release. Budget/performance measurements recorded on the test host; a real low-end laptop matrix is still needed. Source is published on Church Git; complete source and offline downloads are also available on the site.

## Release rules

Keep everything free, monochrome, local for sample analysis and usable without an account. Publish actual implementations and measured verification; keep uncertainty and unsupported behavior visible. No mocked decompiler results or fabricated API success. Native execution is always an explicit analyst-controlled action. Preserve Cloudflare challenge/per-IP protections, source/licenses and a rollback path. Treat continued research as continued research.

## v0.8 browser detection

Real DiE 3.21 with its matching database runs locally on demand, with explicit heuristic labels, raw evidence, report export and sample-bound save/resume. No additional user setup or native debugger bridge is introduced. ExeInfoPE and dnSpyEx integration are outside this release. See docs/DETECTION.md and the release verification record.

## v0.9 controlled experiments

All five middle-ground workstreams are implemented: native integer/pointer function inputs; saved environment recipes and address/API hooks; focused x64/AArch64 static Linux ELF startup/syscalls; ARM/Thumb/AArch64 captured-memory/MMIO experiments; observed coverage and isolated input batches. The existing emulation, recovery and project workflows retain their bounds. See docs/EXPERIMENT-LAB.md and release-verification.json for scope and actual verification. Complete Windows/Linux systems, ARM board boot, arbitrary OS APIs, threads and full runtime compatibility remain deferred.

## v0.10 browser access

Implemented: touch tool navigation and recipe forms; named collections/revisions; connected assembly/native C and resolved control-flow graph; gzip/XZ/Zstandard SquashFS; an isolated local Linux System lab with bounded transfers and temporary whole-guest checkpoints. No companion is required. The original routine debugger and its engine fingerprint are unchanged.

Research: full-system ARM/x64/RISC-V engines, reduced memory budgets, cold-boot images, and physical mobile browser verification. Passing one kernel boot is not arbitrary device compatibility. Full Windows and managed process debugging require separate environment work; no Windows image is redistributed.


## v0.12 — integrated debugger priority

The standalone System lab described in the historical v0.10 entry is no longer shipped. CPU/format selection, loader and dependency checks, Windows import support, ELF32 ARM/Thumb/x86 process loading, process inputs, live memory maps and modeled-write traces now belong in Debugger lab. Full OS/device boot stays unshipped research until it contributes to this workflow. Dynamic ELF linking, TLS, PIE, native dependency execution and broader OS compatibility are still future work.

## v0.15 — portable evidence foundations

Implemented and tested: portable bounded trace observations; selective evidence bundles with exact inventory; 64-bit mapping help; five versioned lesson checklists with save/resume. See docs/EVIDENCE-WORKFLOWS.md for limits, schemas and the distinction between observations and replayable checkpoints. New beginner/intermediate manuals remain unpublished.

Next priorities:
1. Specify and implement a bounded deterministic history recorder for one bare-routine profile, then reverse-step using verified reconstruction. Include edits, hook results, partial writes, mapping lifecycle, virtual files and MMIO positions before extending process profiles. Current traces cannot reconstruct arbitrary past state.
2. Grow trace recording deliberately: budget/eviction controls, mapping-change events, incremental storage/export and documented external trace adapters. Maintain inert import and separate authenticity from checksum integrity.
3. Test the complete lesson/evidence path on physical iPad/iPhone/Android and modest laptops. A narrow desktop viewport is layout coverage, not physical-device performance proof.
4. Improve engine-backed source/instruction relationships, nested/packed structures and correction propagation, indirect-flow recovery and curated library identification with false-positive fixtures.
5. Extend dependency-aware process models and experimental browser-managed routines from concrete failing research cases. Complete OS/device boot remains deferred; the debugger stays the integrated workspace.
6. Add range/field/reconstruction comparisons and reusable recovery recipes with deliberate parameter export. Broaden lessons once the current manuals are approved.

## v0.17 — bounded routine history

Opt-in x86/x64 bare-routine history now supports previous/next boundary, verified seek, reverse address/conditional breakpoint and recorded-access search, and register/memory-page differences in the existing Debugger lab. Earlier states are read-only and the latest live experiment remains intact. Admission stops before the next action at explicit budgets. See docs/TIME-TRAVEL.md for the tested contract.

Still open: persistent/imported timelines, periodic executable checkpoints, branch editing, process/hardware state including syscall/MMIO reversal, and physical-device history measurements. Imported observations remain inert evidence. Next work also includes source/instruction relationships, richer structures, indirect flow and library identification, dependency-aware models, comparisons and recovery recipes. The private manuals are not included.

## v0.18 — Android reconstruction and connected evidence

APK and standard DEX 035/037–040 now have their own browser-local reconstruction path through dex2jar and Vineflower. Multidex class inventory, declared fields/methods, method-byte evidence, decoded manifest/resource XML and bounded resource-table inspection stay in Decompile. Unambiguous source references navigate to classes across DEX files. Native libraries and DEX members can open as child investigations with their parent provenance. Selected reconstructed Java survives project/workspace and Analysis evidence export.

The sixth resumable lesson connects package identity, manifest, a cross-DEX call, original method bytes, notes and an evidence inventory. Imported milestones remain historical; imported output alone cannot satisfy a newly observed step.

Next Android work: precise source/DEX instruction relationships and smali views; APK signature verification; split-package and optional framework/dependency metadata; compact/complex resource coverage; newer and optimized DEX formats. Obfuscated, packed or runtime-loaded code needs separate recovery work. Android execution, ART emulation and installable-project reconstruction are not supplied. See docs/ANDROID.md.

## Windows snapshot analysis — v0.19

Implemented: independent read-only MDMP workspace; captured x86/x64/ARM64 contexts; exception/thread/module/capture inventories; exact unsigned 64-bit memory; missing/conflicting-byte markers; local MSF 7 PDB GUID/age matching with DBI/machine/section checks; public/data symbol search; basic structure/union/scalar/pointer views; candidate frame-pointer chains; hash-bearing JSON report; benign LLVM-PDB/synthetic-dump walkthrough; dedicated field-guide chapter. See docs/CRASH-INSPECTION.md for exact limits and validation.

Still open, in order: real Windows-captured fixture corpus and metadata-based x64 stack unwinding; WOW64/ARM64 unwind coverage; richer PDB field/source/local-variable records; selective crash evidence persistence and typed bookmarks; lazy symbol loading and physical iPad/VoiceOver measurements. Symbol-server access should remain optional and show the exact request before sharing module identity. This release does not claim WinDbg parity or treat stack candidates as verified callers.
