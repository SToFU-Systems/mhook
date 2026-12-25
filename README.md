# mhook

A Windows API hooking library.

## Table of Contents

- [Overview](#overview)
- [License](#license)
- [Usage](#usage)
- [Documentation](#documentation)
- [Build](#build)
- [Version History](#version-history)

## Overview

The [Mhook](https://github.com/martona/mhook) library was created by [Marton Anka](https://github.com/martona) for inline function hooking in Windows x86 and x64 applications. It redirects calls to a replacement function while preserving access to the original function. Hooks can be installed and removed at runtime. Mhook additionally includes Matt Conover's disassembler. The latest original release version is [v2.4](https://github.com/martona/mhook/tree/v2.4). The [last commit](https://github.com/martona/mhook/commit/e58a58ca31dbe14f202b9b26315bff9f7a32598c) was made on March 6, 2014.

**SToFU Systems** now maintains and develops this fork.

Our site: [https://stofu.io](https://stofu.io)

## License

Licensed under the [MIT License](LICENSE).

## Usage

`Mhook_SetHook` and `Mhook_Unhook` retain their Boolean results. Call `Mhook_GetLastStatus` immediately after either operation when a detailed result is needed. The status belongs to the calling thread and is replaced by its next hook or unhook operation.

Successful hook operations preserve the caller's `GetLastError` value. `Mhook_SetHook` also preserves it on failure because detailed errors are reported through `Mhook_GetLastStatus`. `Mhook_Unhook` preserves it for validation failures, while failures involving an installed hook continue to report their documented legacy error through `GetLastError`. Calling through a trampoline adds no error-state changes beyond those made by the original function.

`Mhook_SetHook` follows at most 16 entry-point jumps for both the target and replacement. It rejects longer chains, cycles, and addresses that cannot be read as executable code before changing hook state.

| Status | Meaning | Handling |
| --- | --- | --- |
| `MHOOK_STATUS_SUCCESS` | No reported failure. | Continue normally. |
| `MHOOK_STATUS_INVALID_ARGUMENT` | A required address is null, or the target and replacement resolve to the same address. | Correct the call before retrying. |
| `MHOOK_STATUS_DECODE_FAILED` | The target prologue could not be decoded. | Skip the target or use another hooking method. |
| `MHOOK_STATUS_UNSUPPORTED_PROLOGUE` | The decoded prologue cannot hold a supported patch. | Skip the target or use another hooking method. |
| `MHOOK_STATUS_TRAMPOLINE_ALLOCATION_FAILED` | No suitable trampoline could be allocated. | Retry only if memory availability may have changed. |
| `MHOOK_STATUS_MEMORY_PROTECTION_FAILED` | A required memory-protection change failed. | Stop the operation and retry only if process conditions may have changed. |
| `MHOOK_STATUS_HOOK_NOT_FOUND` | The supplied pointer does not identify an active hook. | Correct the hook lifecycle or pointer before retrying. |
| `MHOOK_STATUS_THREAD_SUSPENSION_FAILED` | A peer thread could not be suspended or inspected, or the list of suspended threads could not grow. | Stop changing hooks and retry only if thread conditions may have changed. |
| `MHOOK_STATUS_PATCH_FAILED` | Publishing modified code failed. | Treat the hook state as uncertain and stop further hook changes. |
| `MHOOK_STATUS_TARGET_MODIFIED` | Another writer modified the target after the hook was installed. | Leave the hook installed and retry only after Mhook's patch has been restored. |
| `MHOOK_STATUS_INVALID_DESCRIPTOR` | The supplied function-pointer slot is misaligned, unreadable, or unwritable. | Pass an aligned pointer to readable and writable `PVOID` storage. |
| `MHOOK_STATUS_INVALID_TARGET` | A target or replacement cannot be read as executable code, or an indirect jump slot is unreadable. | Correct the address or its memory protection before retrying. |
| `MHOOK_STATUS_JUMP_CYCLE` | Entry-point jump resolution encountered an address it had already visited. | Correct the cyclic thunk chain before retrying. |
| `MHOOK_STATUS_JUMP_DEPTH_EXCEEDED` | Entry-point jump resolution would follow more than 16 jumps. | Shorten the thunk chain before retrying. |
| `MHOOK_STATUS_ALREADY_HOOKED` | Either the requested target or replacement resolution chain reached a target with an active hook. | Reuse or remove the existing hook before retrying. |
| `MHOOK_STATUS_THREAD_ENUMERATION_FAILED` | The process's threads could not be listed. | Stop changing hooks and retry only if process conditions may have changed. |
| `MHOOK_STATUS_THREAD_ACCESS_DENIED` | A peer thread refused the suspend, resume and get-context rights Mhook needs. | Do not retry; the process's thread security does not permit hooking. |
| `MHOOK_STATUS_THREAD_BUSY` | A peer kept executing the code being patched or freed, was still exiting, or new threads kept starting. Nothing was changed. | Retry the operation. |
| `MHOOK_STATUS_THREAD_RESUME_FAILED` | A suspended peer could not be resumed and may stay suspended. Reported over any other status, even when the operation returned `TRUE` and its hooks are in place. | Treat the process as possibly deadlocked and stop further hook changes. |

### Batch example

`Mhook_SetHookBatch` installs several hooks at once, all or nothing, and `Mhook_UnhookBatch` removes them the same way. Each `MHOOK_HOOK_INFO` names a slot that holds the function to hook: a successful install replaces it with a trampoline, which a hook calls to reach the original, and a successful removal puts the original back, so one descriptor array serves both calls. The library needs no initialization call; see [Trampoline memory](#trampoline-memory) for releasing trampolines of removed hooks.

<!-- readme-batch-example:begin -->
```cpp
#include <windows.h>
#include <stdio.h>
#include <mhook-lib/mhook.h>

// Each slot starts out holding the real function.
static decltype(&GetCurrentDirectoryW) TrueGetCurrentDirectoryW = GetCurrentDirectoryW;
static decltype(&GetFileAttributesW) TrueGetFileAttributesW = GetFileAttributesW;

static DWORD WINAPI HookGetCurrentDirectoryW(DWORD bufferLength, LPWSTR buffer)
{
    printf("hooked GetCurrentDirectoryW\n");
    return TrueGetCurrentDirectoryW(bufferLength, buffer);
}

static DWORD WINAPI HookGetFileAttributesW(LPCWSTR fileName)
{
    printf("hooked GetFileAttributesW\n");
    return TrueGetFileAttributesW(fileName);
}

static void printFailure(const char* operation, const MHOOK_HOOK_INFO* hooks, unsigned hookCount)
{
    // The call's status is the batch's; each descriptor carries its own.
    printf("%s failed with status %d\n", operation, (int)Mhook_GetLastStatus());
    for (unsigned index = 0; index < hookCount; ++index)
        printf("  hook %u: status %d\n", index, (int)hooks[index].status);
}

int main(void)
{
    MHOOK_HOOK_INFO hooks[] = {
        {reinterpret_cast<PVOID*>(&TrueGetCurrentDirectoryW),
         reinterpret_cast<PVOID>(&HookGetCurrentDirectoryW),
         MHOOK_STATUS_SUCCESS},
        {reinterpret_cast<PVOID*>(&TrueGetFileAttributesW),
         reinterpret_cast<PVOID>(&HookGetFileAttributesW),
         MHOOK_STATUS_SUCCESS},
    };

    if (!Mhook_SetHookBatch(hooks, ARRAYSIZE(hooks)))
    {
        printFailure("Mhook_SetHookBatch", hooks, ARRAYSIZE(hooks));
        return 1;
    }

    // Every call in the process now reaches the hooks, which call through to the originals.
    WCHAR directory[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, directory);
    GetFileAttributesW(directory);

    // The same descriptors remove the hooks and put the real functions back in the slots.
    if (!Mhook_UnhookBatch(hooks, ARRAYSIZE(hooks)))
    {
        printFailure("Mhook_UnhookBatch", hooks, ARRAYSIZE(hooks));
        return 1;
    }

    // Not hooked any more, so this prints nothing.
    GetFileAttributesW(directory);

    // The removed trampolines are only retired. No code here can call them any more, so free them.
    if (!Mhook_ReclaimRetired())
    {
        printf("Mhook_ReclaimRetired failed with status %d\n", (int)Mhook_GetLastStatus());
        return 1;
    }
    return 0;
}
```
<!-- readme-batch-example:end -->

It prints:

```text
hooked GetCurrentDirectoryW
hooked GetFileAttributesW
```

After a successful removal the trampolines are retired, not freed, because a thread may still be about to call one; they keep reaching the original function. `Mhook_ReclaimRetired` frees them once no code can call them any more, which the example does at the end. Link against `mhook::mhook`, as shown under [Install](#install) and [Use as a subproject](#use-as-a-subproject).

The build compiles and runs this exact block as the `mhook.readme.batch_example` test, so it cannot fall out of step with `mhook.h`. The `batch` case in [tests/hook-test.cpp](tests/hook-test.cpp) covers the same calls in more detail, including per-descriptor statuses and preservation of `GetLastError`.

### Threads and access rights

Before it rewrites any code, Mhook suspends every other thread in the process, so none of them can execute bytes that are half written. It lists the threads with a Toolhelp snapshot and repeats the snapshot until one shows no thread it has not already suspended, which normally takes two. A thread stopped inside a range about to be patched is resumed and checked again, up to three times, 100 ms apart. Threads that exit before Mhook reaches them are skipped.

Mhook opens only threads of its own process, and asks for no more than it uses:

| Right | Used for |
| --- | --- |
| `THREAD_SUSPEND_RESUME` | Suspending and resuming the thread. |
| `THREAD_GET_CONTEXT` | Reading its instruction pointer. |
| `SYNCHRONIZE` | Only when a thread refuses suspension, to wait up to 100 ms for it to finish exiting. |

No privilege is required. Each right is checked against the thread's security descriptor, which by default grants the user who created the thread full access, so hooking works from a standard user account and from a Low integrity process; the hook tests pass in both. Mhook never opens another process's threads, so the limits a protected process places on access from other processes do not apply to it.

A thread whose DACL withholds one of these rights, as some sandboxes and anti-tamper components arrange, fails the operation with `MHOOK_STATUS_THREAD_ACCESS_DENIED` and changes nothing, because patching while that thread keeps running would be unsafe. An enabled `SeDebugPrivilege` bypasses thread DACLs.

One race remains. A thread started from outside the process, by `CreateRemoteThread` from another process or by the kernel, can appear after the last snapshot and run while the code is patched. Mhook cannot stop a thread it has not seen.

### Trampoline memory

Each hook's generated code lives in a 64-byte slot of a pool block that Mhook allocates within jump range of the target. Everything else Mhook keeps about a hook lives on the heap, so the pool pages hold nothing but code. The search for a block tries the nearest free address below and above the target alternately, and keeps going on one side after the other runs out of range.

Pool pages are `PAGE_EXECUTE_READ`. A new block is filled while it is only writable and switched to execute-read before any slot is used. A slot is written while every other thread is suspended: its page becomes `PAGE_EXECUTE_READWRITE`, the code is copied in, and the page returns to `PAGE_EXECUTE_READ`, which is checked before the hook is activated. The page stays executable during the write because a hook on a function Mhook itself calls there, such as `VirtualProtect` or `NtProtectVirtualMemory`, may have its trampoline on that page, and the calling thread is never suspended. If a protection change fails, the hook is not installed and the operation reports `MHOOK_STATUS_MEMORY_PROTECTION_FAILED`; a page that could not return to execute-read is left `PAGE_EXECUTE_READWRITE` until the next successful write to it.

A slot is free, active while its hook is installed, retired after the hook is removed, or stranded when a failed installation could not restore its target. Retired slots keep working and are never handed out again until `Mhook_ReclaimRetired` frees them. That call suspends the other threads, fails with `MHOOK_STATUS_THREAD_BUSY` if one is executing a retired slot, and otherwise frees every retired slot and releases every block left empty. It cannot see a hook function that has loaded a trampoline pointer and not yet called it, so call it only once none can still do so, for example after the hooks' callers have finished or at shutdown. A reclaimed trampoline address may be handed out again to a later hook, so a stale copy must not be passed to any Mhook call. Stranded slots are never freed. `Mhook_GetPoolStatistics` reports the counts of each kind, the number of blocks and the address space they hold.

Processes that forbid dynamic code, through Arbitrary Code Guard, cannot make pool pages executable, so hooks cannot be installed there.

### Hook management helpers

- Mhook_IsHooked checks whether a target has an active hook.
- Mhook_GetOriginal returns the original callable trampoline.
- Mhook_RemoveAllHooks removes active hooks on a best-effort basis.
- Mhook_GetVersion returns the linked library version.
```c
const char* version = Mhook_GetVersion();

if (Mhook_IsHooked(target))
{
    PVOID original = Mhook_GetOriginal(target);
}

if (!Mhook_RemoveAllHooks())
{
    MHOOK_STATUS status = Mhook_GetLastStatus();
    /* Handle the failure. */
}
```
The target must be a resolved target address.
Registry lookups are thread-safe, but their results may become stale.

The caller must coordinate trampoline use with removal and reclamation.

Mhook_RemoveAllHooks may partially remove hooks on failure.
It does not update caller-owned pointer slots or automatically
reclaim retired trampolines.

The version string is owned by the library and must not be freed.

## Documentation

The API reference documents the public interface, rendered from the Doxygen
comments in `mhook-lib/mhook.h` through Breathe and Sphinx.

Build it with:

```powershell
setup.bat --docs
```

The result lands in `_docs/html/index.html`.

Doxygen must be on `PATH`. The Python packages are provisioned automatically
and are never installed system wide: `setup.bat` provides the virtual
environment, and `--docs` installs the versions pinned in
`docs/requirements.txt` into it. It is the only command that needs a
third-party package; the library build itself needs none.

CI builds the documentation on every pull request and uploads the rendered HTML
as a build artifact, so it can be read without building anything locally.

## Build

### Requirements

- Windows, targeting x86 or x64. The library runs on Windows Vista or newer.
- CMake 3.24 or newer, available on `PATH`.
- Python 3.9 or newer, for `setup.bat`.
- For MSVC builds: Visual Studio 2022 or Build Tools 2022 with C++ tools and a Windows SDK.
- For MinGW builds: a MinGW-w64 GCC toolchain, with its root in `MHOOK_MINGW_X86_ROOT` or `MHOOK_MINGW_X64_ROOT`.
- clang-format 20.1.8, for `setup.bat --format` and the pre-commit hook.

### setup.bat

`setup.bat` is the single entry point for every build task. It checks that
Python is on `PATH`, creates `.venv` on first use and runs everything inside
it, so no command this project offers installs a package into your global
site-packages. The Git hooks, the VS Code tasks and CI all route through it for
the same reason.

| Command | Effect |
| --- | --- |
| `setup.bat --build TYPE` | Configure, build and install |
| `setup.bat --run-tests TYPE [--exhaustive]` | Build, then run the tests with JUnit and HTML reports |
| `setup.bat --package TYPE` | The full pipeline, then package with CPack |
| `setup.bat --docs` | Generate the API documentation into `_docs/html/` |
| `setup.bat --format` | Format the sources with clang-format |
| `setup.bat --format-check` | Check formatting without modifying files |
| `setup.bat --clean` | Remove `_build`, `_install`, `_package` and `_docs` |
| `setup.bat --replay TYPE TEST SNAPSHOT/all` | Replay one or all saved tests |

`TYPE` is `<arch>-<config>`:

| Architecture | Configuration |
| --- | --- |
| `x86`, `x64`, `mingw-x86`, `mingw-x64` | `debug`, `release`, `relwithdebinfo` |

For example:

```powershell
setup.bat --build x64-debug
setup.bat --run-tests x86-release
setup.bat --run-tests x64-debug --exhaustive
setup.bat --package x64-relwithdebinfo
```

`--run-tests` uses CI-sized workloads by default. Add `--exhaustive` for the
longer variants of the concurrent hook, reuse, export sweep and reclaim churn
tests.

### CMake presets directly

```powershell
cmake --preset x64-debug-configuration
cmake --build --preset x64-debug-build
ctest --preset x64-debug-test
```

MinGW presets follow the same pattern with a `mingw-` prefix on the
architecture, and activate only when the matching environment variable is set.

### Install

`setup.bat --build TYPE` installs into `_install/<arch>/<config>`. Each
architecture and configuration has its own install directory.

An installed package can be used from another CMake project:

```cmake
find_package(mhook 3.0 CONFIG REQUIRED)
target_link_libraries(your_target PRIVATE mhook::mhook)
```

Configure that project with `CMAKE_PREFIX_PATH` pointing to the chosen install
directory. The public header is available as `<mhook-lib/mhook.h>`.

### Use as a subproject

Mhook can also be consumed directly from source, with `FetchContent` or a
plain `add_subdirectory`:

```cmake
include(FetchContent)
FetchContent_Declare(mhook
    GIT_REPOSITORY https://github.com/SToFU-Systems/mhook.git
    GIT_TAG        v3.0.0)
FetchContent_MakeAvailable(mhook)

target_link_libraries(your_target PRIVATE mhook::mhook)
```

Consumed this way, mhook builds neither its tests nor its examples, and it does
not touch your project's packaging. Its tests are gated on
`MHOOK_BUILD_TESTING` rather than the usual `BUILD_TESTING`, so enabling CTest
in your own project does not drag them into your build; pass
`-DMHOOK_BUILD_TESTING=ON` if you do want them.

### Compiler warnings

Every mhook target builds against one warning baseline, set by
`mhook_enable_warnings` in `cmake/MhookPlatform.cmake`:

| Compiler | Flags |
| --- | --- |
| MSVC | `/W4` |
| MinGW GCC | `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion` |

The presets set `CMAKE_COMPILE_WARNING_AS_ERROR`, so any build through a
preset, `setup.bat` or CI fails on a new warning. The consumer tests fail on a
warning even outside the presets, because they exist to prove that the public
header compiles cleanly. A project that vendors mhook keeps its own policy: it
gets the warnings, never the errors, so a newer compiler cannot break its
build. To look past a warning locally, configure with
`--compile-no-warning-as-error`.

`/W4` rather than `/Wall`: `/Wall` mostly reports padding, inlining and
Windows SDK header noise.

GCC's `-Wconversion` and `-Wsign-conversion` are stricter than anything in
MSVC's `/W4`, so a change that is clean under MSVC can still fail the MinGW CI
jobs. Two patterns keep them quiet without hiding anything:

- A value stored in a narrow bit-field is computed in `unsigned` arithmetic
  with the mask applied last, as in `((unsigned)(a) >> 6) & 3u`. GCC only
  accepts that the result fits when the mask is the outermost operation on an
  unsigned value; a `(U8)` cast or a mask on a promoted `int` still warns.
- Arithmetic that is meant to wrap, such as adding a signed displacement to an
  unsigned address, converts the signed operand explicitly, so the wrap is
  visibly intended.

Fix a warning rather than suppress it. When a warning cannot be fixed without
making the code worse, suppress it locally with `#pragma warning(push)` and
`pop` around the smallest possible region, add a comment saying why, and add
the suppression to this table. Suppressing a warning for a whole target or
for the whole project is not allowed.

| Warning | Where | Why |
| --- | --- | --- |
| C4201 | `INSTRUCTION_OPERAND` in `disasm.h`, `X86_INSTRUCTION` in `disasm_x86.h` | The anonymous unions are standard C11 and C++, and GCC accepts them in gnu99. Only MSVC's C front end calls them an extension. Naming them would change every user of the fields. |
| C4324 | `INSTRUCTION_OPERAND` in `disasm.h` | The padding it reports is exactly what the 16-byte alignment of `U128` asks for. |

## Version History

| Version | Date | Highlights |
| --- | --- | --- |
| Unreleased (3.0.0) | Not yet released | Template layout, C99, versioned package, generated docs, warning-clean build. |
| [Original 2.4](https://github.com/martona/mhook/tree/v2.4) | 2014-03-05 | Last original release. |

See [CHANGELOG.md](CHANGELOG.md) for detailed changes.
