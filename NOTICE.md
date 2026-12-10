# Notices

This module is distributed under GPL-3.0, as was the Solovey UI source from
which it was extracted. Original authorship and notices remain applicable:
see the [original notices](https://github.com/AviaryDevs/solovey-ui/blob/ef62c911cd870b3c4eba54a769f0ba659ddc568d/NOTICE.md).

The executable-object, process-evidence, listener-evidence, mount-evidence,
systemd executable and procd executable packages and their unit tests came from
[`internal/ops`](https://github.com/AviaryDevs/solovey-ui/tree/ef62c911cd870b3c4eba54a769f0ba659ddc568d/internal/ops)
at the recorded commit. Linux route and TUN evidence and their fixtures came
from the Panel's `network/planner` and `network/nftables` at the same commit.
This module uses the canonical listener evidence and network identities from
Solovey Host.

`brokertransport` and its Linux socket tests originated in Solovey UI's
`internal/ops/privilegedbroker` at the same baseline. Its reader observes
credentials and frames; the consumer still provides the wire decoder and
retains operation policy, attestation, dispatch, and diagnostic retention.

The import merge includes the scoped source history as an ancestor, without
rewriting any published Platform commit or tag. Use `git log --full-history
-- <path>` to inspect it. Historical commits retain authors and dates and carry
an `Original-Commit` trailer pointing to the exact original GitHub commit.
Filtering rewrites the tree and parent IDs so unrelated Panel files are not
part of the imported history.
