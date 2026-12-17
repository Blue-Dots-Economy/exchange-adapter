# ADR-0005 — The crawl can sign with the key manager's keyset

**Status:** Accepted
**Date:** 2026-12-07
**Issues:** Blue-Dots-Economy/exchange-adapter#4

## Context

ADR-0002 gives the crawl its own copy of the signing key in config. A Blue Dots
exchange keeps its keys in Vault (R1.1): the sign step reads them through the
key manager, and keys are rotated there. A second copy in a config file is a
secret outside Vault, and a rotation that changes Vault but not the file makes
the crawl sign with a key the other exchange no longer accepts.

## Decision

The crawl takes its keys from one of two places, set by `signingKeyFrom`:

- `config` (default): `signingPrivateKey` and `keyId`, as ADR-0002.
- `keyManager`: the keyset the key manager holds for `participantId`, read for
  every discover. The key manager is the top-level `plugins.keyManager`, which
  the adapter hands to the crawler before starting it.

With `keyManager`, `signingPrivateKey` and `keyId` are refused, and a crawler
given no key manager refuses to start.

## Alternatives considered

- **Keep the key in config, filled from Vault at deploy time.** Still a copy
  outside Vault, and still stale after a rotation until the next deploy.
- **Add the key manager to the crawler provider's constructor.** Changes the
  plugin interface every crawler implements, for a need only this deployment
  has; an optional interface (`definition.CrawlerKeys`) leaves the rest alone.

## Consequences

- One key, one place: rotating in Vault changes what the crawl signs with at
  its next discover.
- The key manager is configured twice in the adapter config, once for the
  modules and once at the top level. Same values, so a YAML anchor keeps them
  in step.
- Every discover reads the keyset from Vault, as the sign step does for every
  message; a page of up to 100 records costs one read. A Vault outage fails the
  pass, which sends nothing unsigned.
