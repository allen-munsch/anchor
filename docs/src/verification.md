# How verification works

## Writing an event

1. A client signs an identity event and submits it through CometBFT.
2. CometBFT agrees on a block and its transaction order. Anchor's application
   applies the identity rules in that order. Successful events update the
   ledger's identity state.
3. Anchor commits the resulting state to a Merkle tree. The root is a compact
   commitment to the identity states at that block height.

## Reading state

The client fetches a signed header and requests the identity state and its
Merkle proof from the node. It verifies the header using the chain ID and
validator set from a trusted genesis file. It checks that the commit was signed by
validators representing more than two-thirds of the trusted voting power. It
then uses the header's application hash as the root against which to check the
proof.

A proof can establish that a particular identity state exists or that the
identity is absent at that height. The header at height N commits to application
state after block N − 1, so the client queries that earlier height when using
the header for verification.

The genesis file is part of the trust setup. A valid proof ties the reply to
the chain and validator set the client trusts. Under the proposed cooperative
model, member elections would determine who operates those validators.

## Reading history

A client can also fetch an identity's signed events and replay them from
inception. It checks that the replay reaches the same state it verified with
the Merkle proof. That gives a reader both the current authority state and the
sequence of events that produced it.
