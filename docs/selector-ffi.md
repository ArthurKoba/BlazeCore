# Embedded selector control

BlazeCore exposes the same named-selector choices used by its process controller
through the Android JNI and Apple C ABI. The host owns observation, scheduling,
leastPing policy, and fallback. The engine publishes choices for future routes.
Existing TCP streams and UDP associations retain their selected route.

## Contract

The library exposes these C functions.

```c
#define BLAZECORE_CAP_SELECTOR_CONTROL UINT64_C(1)
uint64_t blazecore_get_capabilities(void);
int32_t blazecore_select_outbound(long handle, const char *group, const char *member);
```

Android exports the methods of `com.blazecore.BlazeCoreNative`.

```java
public static native long getCapabilities();
public static native int selectOutbound(long handle, String group, String member);
```

JNI descriptors are `()J` and `(JLjava/lang/String;Ljava/lang/String;)I`.
Capability bit 0 advertises this contract. The getter needs no session or logger.
Names contain 1–127 UTF-8 bytes and no control characters. Strings are borrowed
for the call. Error codes carry no supplied names or configuration.

| Code | Result |
| --- | --- |
| 0 | Choice published |
| -1 | Invalid name or pointer argument |
| -2 | Session stopped, failed, or handle stale |
| -3 | Session starting |
| -4 | Unknown group |
| -5 | Member outside the selector |
| -6 | Entry is not a selector |
| -7 | Busy or callback |
| -8 | Internal error with no publication |

Each successful start returns a distinct positive handle, including descriptor
and packet-flow starts. Stops also require the matching handle. Identifiers
are never reused within the process. Exhaustion rejects start.

## Ownership and concurrency

The session retains an in-memory `SelectionOwner` and the compiled shared
`SelectionView`. No HTTP listener or persisted choice is created.
Controller configuration and url-test groups retain their existing FFI checks.

Calls execute synchronously using a nonblocking attempt to lock the selection
owner. There is no queued command. A busy return guarantees that call cannot
apply later. Publication and its result occur in the same critical section.
This replaces the proposed 64-command queue and two-second timeout with an
immediate bounded admission decision. No network or disk work runs there.

The global service slot is held only long enough to obtain the matching
session. Stop removes that slot and closes the selection owner before stopping
the runtime. Commands already admitted serialize with this close. The previous
owner cannot reach a newly started session. Start, stop and select reject
calls from socket-protect and packet-flow callbacks. The synchronous setter
supports a host Tokio blocking-work executor and never enters a nested
runtime. A Tokio context alone does not cause a busy result.

## Delivery

An uncommitted build identifies the base Git revision, source-tree identity,
dirty state and source patch digest. Its version alone cannot identify the
implementation. Android bundles contain per-ABI SHA-256 digests, capabilities,
this contract, the matching C header and dependency notices.

Host packet-flow and descriptor tests exercise the shared stack. Android
JNI compilation, emulator traffic and signed Apple Network Extension traffic
are distinct acceptance results. Apple native build and signed extension
acceptance require a Mac with Xcode.
