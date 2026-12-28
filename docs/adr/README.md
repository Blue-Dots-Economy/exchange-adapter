# Architecture Decision Records

One file per decision, numbered, never edited after acceptance. A decision
that turns out wrong is **superseded** by a new record, not rewritten. The
point of the log is to answer *why does this look the way it does*, and a
rewritten record cannot answer it.

Start from [`0000-template.md`](0000-template.md).

| # | Decision | Issues |
|---|---|---|
| [0001](0001-crawled-catalogs-are-published-as-regular.md) | A crawled catalog is published as REGULAR, never MASTER | network-adapter#76 |
| [0002](0002-the-crawl-signs-with-its-own-key.md) | The background crawl signs for itself, with the sign step's key under the same names | network-adapter#76 |
| [0003](0003-paging-a-crawl.md) | A crawl pages in the signed body and ends on the reported total | network-adapter#76 |
| [0004](0004-sending-a-request-to-another-network.md) | Sending a request addressed to another network: who decides, where it goes, whose key signs it | network-adapter#78 |
| [0005](0005-the-crawl-signs-with-the-key-manager.md) | The crawl can sign with the key manager's keyset instead of a key in config | exchange-adapter#4 |
| [0006](0006-actions-between-blue-dots-exchanges.md) | Actions between Blue Dots exchanges: who may send one, where it goes, which pack it reaches | exchange-adapter#10, #11, #12 |
