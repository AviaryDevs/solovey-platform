# Solovey Platform

In-process operating-system adapters for Solovey. The module owns process,
listener and filesystem evidence, verified executable objects, and the bounded
systemd and procd executable adapters. It also owns Linux route, TUN and
egress hook observations and exposes the capability values shared by callers.
Callers supply product policy, network allocations and
operation authority. Importing the module starts no processes or listeners.

Linux-specific behavior is tested on Linux. Portable code and explicit
unsupported-platform stubs are also tested on Windows. The module does not
import a Core provider, the Panel, or Solovey Runtime.

Run `go test -race -count=1 ./...` with `GOWORK=off`.

See [NOTICE.md](NOTICE.md) for source provenance. Library versions are build
inputs, not Solovey product releases.

`network/listen` owns the TCP bind retry for an explicitly configured address
that no longer belongs to this host. The caller supplies the fallback warning.

`dnsevidence` observes multicast interface eligibility and ownership of the
local resolve1 bus name. Callers use those facts to validate selected DNS
transports.

`listenerevidence.ObserveInventory` returns a best-effort Linux socket and
process snapshot within a Host observation budget. Its results are not a
process-specific ownership proof and cannot grant operation authority.

`network/proxyhttp` constructs direct, HTTP(S) proxy and context-bounded SOCKS5
clients. An explicit proxy always requires the caller's URL admission policy.
Construction does not dial or read feature settings.

`network/ordinarypath` verifies the namespace, socket and egress route for
already admitted connections and unprivileged ICMP echo. Product policy
still attests the expected namespace and decides which destinations to allow.

`brokerstate` owns the typed local envelope and the existing durable receipt
format: replay, fences, completed authority, bounded compaction and interrupted
write recovery. The product supplies the admitted root and ownership check,
registered operations, peer proof and legacy retention policy. Local records
share the journal lock and never register a broker operation. Its dispatcher
serializes admitted mutations with local authority cleanup, rechecks authority
before replay and effects, and returns only a bounded reply. The caller binds
the closed operation registry and supplies its authentication checks.

`brokertransport` owns the bounded request/reply exchange on an already
selected local endpoint. Cancellation closes connected I/O. Peer attestation
and the product's fixed socket and verb policy remain with the caller; an
unconfirmed outcome never grants permission to retry.

`containerfacts` reads the local process, mount and user namespace facts used
in container posture. Product profiles decide the expected mounts and
capabilities; the observation does not attest a container engine or topology.

`durablefs` owns the local write, sync and publication operations used after
the caller admits the paths and selects the rollback policy.
