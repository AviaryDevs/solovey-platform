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
retains operation policy, attestation, and diagnostic retention.

The import merge includes the scoped source history as an ancestor, without
rewriting any published Platform commit or tag. Use `git log --full-history
-- <path>` to inspect it. Historical commits retain authors and dates and carry
an `Original-Commit` trailer pointing to the exact original GitHub commit.
Filtering rewrites the tree and parent IDs so unrelated Panel files are not
part of the imported history.

TCP listener handling and its unit tests were adapted from the
[Product listener adapter](https://github.com/AviaryDevs/solovey-ui/tree/b528a58fa1cc0b2dc7e011dde0d50ca11479e3b1/network/bind).
The scoped history preserves authorship, earlier filenames and original commit links.
Relocation `6c0fdff1a3116e7c5c8b930cac3d77fac434dd83` precedes implementation edits.

The bounded Linux socket inventory and tests come from the
[Product host-surface adapter](https://github.com/AviaryDevs/solovey-ui/tree/c1f48af16bb42b2e437eeccb2620efc2333b8ee1/components/server-protection/service/hostsurface).
The scoped history `2b6edde91469f3f36ac8238ececf0337b944f904` is retained as
an ancestor; `783cf3d73df7c1c6d6fe6c65e36e5ce16f79e5fb` preserves the four
source blobs before adaptation. Only raw observation and its tests moved;
Panel registry, SQLite lifetime, and SSH authority are not Platform inputs.

The HTTP proxy transport and fixtures came from the Product's
[`componentkit/telegram/http.go`](https://github.com/AviaryDevs/solovey-ui/blob/c1f48af16bb42b2e437eeccb2620efc2333b8ee1/componentkit/telegram/http.go)
and `components/telegram/service/telegram_test.go`. The 15-commit ancestry
`a305dfc45e5a57600745de5ff5eb415b7ec7acab` keeps the original paths and
authorship, and relocation `05cd45f7b5424059b91b9a54bd0d708230eb5f7c` keeps
the two original blobs before adaptation. The Product still admits proxy URLs
and owns SQLite and Telegram integration fixtures.

Ordinary route-bound TCP/UDP and capless ICMP execution and tests came from
[the Panel's BlockCheck adapter](https://github.com/AviaryDevs/solovey-ui/tree/8e8fc19079f0ae69774f78489910d6f4d1568ef9/components/blockcheck).
History `94591ab9a82f994fcb9147b489fc62fc1d95c6a3` preserves the original authors,
dates and commit links. Relocation `3082c79f5de0649defb983a3b1a070d93e5909e3`
matches all four source blobs. The namespace broker and target admission
remain in the consumer. Rule parsing and socket observations come from the
existing `network/routeevidence` owner.

Local container observations and parser tests come from the
[Panel deployment adapter](https://github.com/AviaryDevs/solovey-ui/tree/694f0c3149fb0169f12f671c8855f28b0cd36e59/service/deployment).
Scoped ancestry `8d891898e6dfc07c506c2dc358fb5ff08c88f4f0` and byte-identical
relocation `210f77e9c497d0b981a6f69aa4313377e8768832` precede the split.
Profile policy, presentation and directory revision identity stay in Panel.

The dispatch sequence in `brokerstate/dispatch.go` comes from
[the Panel broker](https://github.com/AviaryDevs/solovey-ui/blob/694f0c3149fb0169f12f671c8855f28b0cd36e59/internal/ops/privilegedbroker/server.go).
Scoped history `04c98fdc03da8d546f1962b49d0b1084d842fa0a` and byte-identical
relocation `a98bdefaf4c555ab3365921992a4be5c60ac26f2` precede adaptation.
Peer and writer attestation, the verb registry, audit, and installed policy
remain with the composing broker.
