# Mhook architecture

Mhook installs inline function hooks inside the calling Windows process on x86 and x64. A hook redirects calls at the resolved target entry. A callable trampoline lets the replacement run the original function. This document describes the SToFU Systems `development` branch.

## Components and ownership

```mermaid
flowchart TB
    App["Application or test"] --> API["Public API and caller-owned slots"]
    API --> Engine["Hook engine in mhook.c"]
    Engine --> Decoder["Bundled x86 and x64 decoder"]
    Engine --> Windows["Windows memory and thread APIs"]
```

| Component | Responsibility |
| --- | --- |
| [Public header](src/mhook-lib/include/mhook-lib/mhook.h) | Declares install and removal APIs, batch descriptors, diagnostics, and reclamation. A `MHOOK_HOOK_INFO` descriptor points to a caller-owned function-pointer slot and carries a per-request status. The caller keeps the descriptor array and slots valid during the operation. |
| [Hook engine](src/mhook-lib/src/mhook.c) | Resolves and validates requests, decides which instructions can be relocated, stages and commits code changes, owns the registry and trampoline pool, and coordinates peer threads. |
| [Bundled decoder](src/disasm-lib/include/disasm-lib/disasm.h) | Supplies decoded instruction lengths, types, and operand metadata through `DISASSEMBLER` and `INSTRUCTION`. The engine decides how that metadata affects patching and relocation. |
| [Build](CMakeLists.txt) | Builds the [static library](src/mhook-lib/CMakeLists.txt) as `mhook::mhook` with the [decoder objects](src/disasm-lib/CMakeLists.txt) embedded. Examples and tests are optional consumers. |

The engine owns a heap-allocated `HookEntry` for each occupied code slot. An entry records the resolved addresses, decoded span, original bytes, expected patch, and staged slot image. A `TrampolineBlock` owns the executable allocation and tracks its fixed-size slots. Callers borrow executable addresses and own the storage in which Mhook publishes them. The process-wide `g_registryLock` serializes operations on the registry and pool. Diagnostic status lives in thread-local `g_lastStatus`.

## Install and removal transactions

`Mhook_SetHook` and `Mhook_Unhook` submit one descriptor to the corresponding batch API. `installHookBatch` and `removeHookBatch` hold the registry lock across preparation and commit. Commit functions suspend and inspect peer threads before changing live code. They publish caller slots and registry changes only after every target write in the batch succeeds.

```mermaid
flowchart TB
    Start["Set or unhook batch"] --> Prep["Validate and prepare under registry lock"]
    Prep -->|Ready| Threads["Suspend and inspect peers"]
    Prep -->|Failure| Fail["Clean up and report failure"]
    Threads -->|Failure| Fail
    Threads -->|Ready| Commit["Patch or restore all targets"]
    Commit -->|All writes succeed| Publish["Publish slot and registry changes"]
    Commit -->|Write fails| Undo["Roll back earlier writes in reverse order"]
    Publish --> Resume["Attempt to resume peers and report result"]
    Undo --> Resume
```

### Installation and relocation

1. `prepareHookBatch` validates each request and checks conflicts within the batch. `prepareHook` resolves both target and replacement through supported entry jumps. Resolution rejects cycles, excessive depth, invalid executable addresses, and chains that reach an already hooked target.
2. `DisassembleAndSkip` reads a validated snapshot through the bundled decoder. It advances by whole instructions until the patch fits. A decode failure, early branch, call or return, or an unsupported RIP-relative operand can prevent installation. On x64 it records the supported RIP-relative `mov` and `lea` forms in `MHOOKS_PATCHDATA`, which also constrains slot placement. `FixupIPRelativeAddressing` adjusts the copied displacements for the trampoline's execution address so the relocated instructions refer to the same addresses.
3. `buildHookCode` stages the trampoline, the jump stub if needed, and the exact target patch. `commitHookBatch` writes each reserved slot before patching its target. `installPreparedHook` rechecks the target against the saved original bytes before writing. `publishHookBatch` activates entries and updates all caller slots while peers are still suspended.

### Removal and rollback

`prepareUnhookBatch` looks up each supplied trampoline in the active registry, rejects duplicate entries, and verifies the expected installed bytes. `commitUnhookBatch` checks the patch again through `restoreHookTarget` before restoring the saved bytes. A mismatch reports `MHOOK_STATUS_TARGET_MODIFIED` and prevents the engine from overwriting that target. After all restorations succeed, the caller slots receive the resolved targets and the active entries move to the retired list.

| Failure point | Effect |
| --- | --- |
| Preparation or peer suspension | No target writes or caller-slot publication. Unpublished install reservations are returned to the pool. Suspension cleanup attempts to resume all peers the operation suspended. |
| Install commit | If the current target write fails after copying bytes, `installPreparedHook` attempts local restoration. `rollbackHookBatch` restores earlier committed targets in reverse order. If one of those restorations reports failure, its slot is stranded because the target may still reach it. |
| Removal commit | `rollbackUnhookBatch` attempts to reinstall the patches on already restored targets in reverse order. Registry entries and caller slots keep their active values. If a patch cannot be reinstalled, live code can differ from the active registry and the operation reports the rollback failure. |
| Peer resume | `MHOOK_STATUS_THREAD_RESUME_FAILED` takes precedence in `Mhook_GetLastStatus`. A completed transaction remains committed and can return `TRUE` with this status. |

Batch descriptors carry per-request diagnostics. The Boolean result reports transaction success, while `Mhook_GetLastStatus` reports the calling thread's overall status. Installation preserves `GetLastError`. Removal preserves it on success and retains legacy errors on documented failure paths. See the [public header](src/mhook-lib/include/mhook-lib/mhook.h) for the detailed API contract.

### Thread and memory rules

- The registry lock serializes Mhook operations. `ThreadSuspension` owns the suspension records for one operation. `suspendOtherThreads` repeats Toolhelp snapshots until it finds no new peer or reaches its pass limit. It inspects peer instruction pointers and retries if a peer is inside a target range about to change. Reclamation checks retired slot ranges instead. The calling thread keeps running. A thread created from outside the process after the final snapshot may escape suspension.
- Stage code and allocate hook metadata before suspending peers. Keep heap work out of the suspended phase because a peer may hold the heap lock. The suspension records grow using `VirtualAlloc`.
- Trampoline blocks normally use `PAGE_EXECUTE_READ`. `writeSlotCode` temporarily makes the slot page `PAGE_EXECUTE_READWRITE`, copies the staged code, verifies the return to execute-read, and flushes the instruction cache before target patching. The page stays executable during the write because another trampoline on that page may be called by the committing thread. A failed return to execute-read can leave the page writable and executable and prevents publication of the new hook.
- Target writes temporarily make the prologue writable and executable. Installation checks the instruction-cache flush and restoration of page protection. `restoreHookTarget`, shared by removal and install rollback, calls both operations after copying the original bytes but currently ignores their return values. A success from this restoration path alone therefore does not establish that either operation succeeded.

## Trampoline execution and call-through

```mermaid
sequenceDiagram
    participant C as Caller
    participant T as Target entry
    participant S as Slot stub
    participant H as Replacement
    participant O as Trampoline and original body
    C->>T: Call target
    alt Direct jump reaches replacement
        T->>H: Jump directly
    else Replacement needs a stub
        T->>S: Jump to the slot stub
        S->>H: Jump to replacement
    end
    opt Replacement calls the original
        H->>O: Call through the published slot
        Note over O: Run relocated instructions and jump past the patched span
        O-->>H: Return original result
    end
    H-->>C: Return replacement result
```

The slot's optional jump stub is the incoming path to the replacement. The callable trampoline is the outgoing path to the original body. It runs the copied instructions and jumps to the resolved target plus the full decoded span, so it bypasses the entry patch. The replacement and its call-through pointer use the target's signature and calling convention. Calling the patched entry from the replacement redirects execution to the replacement again.

## Hook and trampoline lifetime

```mermaid
stateDiagram-v2
    state "Free slot" as Free
    state "Reserved entry" as Reserved
    state "Active hook" as Active
    state "Retired hook" as Retired
    state "Stranded slot" as Stranded
    state "Block released" as Released
    [*] --> Free
    Free --> Reserved: Prepare install
    Reserved --> Active: Publish complete install
    Reserved --> Free: Release unpublished reservation
    Reserved --> Stranded: Earlier target could not be restored
    Active --> Retired: Publish complete removal
    Retired --> Free: Reclaim after callers quiesce
    Free --> Released: Reclaim an empty block
```

A retired trampoline remains callable. `Mhook_ReclaimRetired` checks whether a peer is executing inside any retired slot, and leaves the pool unchanged if the safety check fails. The caller must also ensure that nobody can later use a retained trampoline pointer, including a thread that loaded it and has yet to call it. After successful reclamation a future hook can reuse the address. Stranded slots stay occupied permanently.

`detachReclaimable` makes retired slots reusable and detaches empty blocks during the coordinated phase. `freeReclaimed` releases detached entries and blocks after peers resume. If a peer cannot resume, the engine leaves the detached allocations in memory because that peer may hold the heap lock. `Mhook_GetPoolStatistics` reports active, retired, stranded and free slots and pool usage. `Mhook_GetTarget` resolves a currently active trampoline to its target.

The [hook tests](tests/hook-test.cpp) exercise call-through, batch failures, thread coordination, protection changes, stranded slots, and reclamation.
