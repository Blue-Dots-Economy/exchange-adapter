# ADR-0006 — Actions between Blue Dots exchanges

**Status:** Proposed
**Date:** 2026-12-23
**Issues:** Blue-Dots-Economy/exchange-adapter#10, #11, #12

## Context

From R2.1, a user on one Blue Dots exchange acts on a copy of a record another
exchange holds (apply, connect, request a service; whatever the network config
defines). The action carries personal details and creates a row on the other
exchange, so the receiving Adapter must know the sender may ask for it.

Until now `checkCrossNetworkRequester` judged discover only: a non-discover
action from an exchange with no agreement passed as an ordinary participant,
and a `confirm` got an empty signed ACK.

ADR-0004 sends a transaction to `context.bppUri`, taken from the catalog. A Blue
Dots action does not start from a catalog answer the user holds: it starts from
a copy stored in this exchange's own signals-search, which keeps no `bppUri`.

## Decision

1. **A non-discover action needs an active agreement.** The sender must be an
   active (not suspended) exchange whose agreement makes it a requester of the
   target's schema pack. A `confirm` must also name the sender as
   `source_item.item_network`. Anything else is NACK `AUT_UNAUTHORIZED_ACTION`.
2. **The destination is the origin of the peer's registry `baseUrl` + `/confirm`.**
   The registry entry is the one address the handshake verified; the front door
   forwards `/confirm` to the receiver.
3. **The copy names the peer; the agreement names the pack.** The target is
   mapped back to the peer's pack through the agreement whose target pack (the
   mapping's `mapTo`, or the pack itself) matches the copy's domain and type. A
   copy's network is the peer's exchange id, so it is not compared. Two agreed
   packs mapping to the same domain and type is refused `EXCHANGE_NOT_ADMITTED`:
   the copy cannot say which one it came from.
4. **`message.action` is read and written in one place per side**
   (`pkg/exchange/actionmsg`), so its encryption (R2.4-R2.5) changes one place.

## Alternatives considered

- **Keep letting unknown senders through.** A `confirm` asserts a user and their
  personal details; accepting one from an exchange with no agreement is the gap
  R2.1 exists to close.
- **Store `bppUri` with each copy.** The copy would carry a destination chosen by
  the sender of the catalog, unchecked, for as long as the copy lives; the
  registry entry is checked at the handshake and changes when it does.
- **Pick the first matching pack when two map to the same type.** An action
  could reach a pack the user never saw, under rules the user never agreed to.

## Consequences

- Rule 1 changes Release 1 behaviour: a non-discover message from a network
  with no active agreement, which used to pass, is now refused.
- Rule 2 differs from ADR-0004 decision 3 for actions between Blue Dots
  exchanges. ADR-0004 still applies to the upstream transaction path.
- Rule 3 makes two packs of one exchange that map to the same local type
  unusable for actions until one mapping changes.
