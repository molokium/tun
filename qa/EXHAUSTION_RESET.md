# Opt-in smux exhaustion reset

`reset_on_exhaustion_pool_size` is an optional **server-side smux router**
setting. Omit it or set it to `0` to disable the reset and retain existing
behavior. Example for a dedicated pool supplied by one client whose
`dial_size` is 32:

```json
"main": {
  "mode": "smux",
  "retry_on_write": 1,
  "reset_on_exhaustion_pool_size": 32
}
```

Keep this number in sync with that client's `dial_size`. It is not negotiated
or verified with the client. A value that is too high may prevent recovery;
a value that is too low can reset a partially established pool. Do not use
this mechanism for a pool shared by independent dialers, unless the configured
size accurately describes the complete dedicated pool. A negative value, or a
positive value on a non-smux router, fails startup.

When a request attempts to open a stream, the pool tries its sessions. Only
when exactly the configured number of sessions are present, every one has
returned `smux.ErrGoAway` in that attempt, no other session failed during that
attempt, no tracked transport failure has been observed, and no session reports
itself closed, the pool atomically
removes that exact set and closes those sessions. This deliberately disconnects
all active streams on them. New sessions added after the atomic removal are not
closed by that reset. The triggering request fails; it is not replayed.

The dialer is expected to reconnect normally, but recovery depends on the
network, the dialer, and the backend being available. The process does not
restart and sends no separate restart signal. A one-minute per-pool cooldown
prevents repeated resets; if a new pool is exhausted during that minute, new
requests fail until a later request after the cooldown. The timer is in memory
and resets when the process restarts. No request means no new exhaustion check.

A tracked transport failure is disqualifying, but no software check can prove
that a silent network path is healthy. This is not a guarantee of uninterrupted
service. Misconfiguring the expected count or sharing the pool can result in
an unwanted reset and disconnect working users. Secure the tunnel as usual;
this feature does not alter TLS, authentication, or routing policy.

## Isolated test

`qa/integration/test_smux_exhaustion.py` builds a temporary copy of the pinned
smux module with its initial stream ID moved near the maximum, so exhaustion
occurs after three opens per session. The actual dependency, protocol, and
project source are not modified by the fixture. The tests use local fake-SSH,
TLS with certificate verification, local backends, a process RSS watchdog,
and pool sizes 1, 2, and 32. They also check disabled and incomplete pools,
active-stream disconnection, and subsequent forwarding after reconnection.
They require Linux `/proc`, Python 3, OpenSSL, and the project's Go toolchain
and cached smux module. The fixture fails explicitly if the pinned smux version
or internal source shape changes and needs to be updated.
