# bdk_wayscript

Waystone outputs and Wayscript, as [SHRINCSnet](https://shrincsnet.com) runs them: the drafts of
[BitcoinWaystone/bips](https://github.com/BitcoinWaystone/bips) (pull requests 1 to 3, at `411ae094`,
`e656aaba` and `32ad5511`) with one change, **witness version 3 instead of 2**. The node is
[shrincsnet/bitcoin-dev, branch `waystone-hashstone`](https://github.com/shrincsnet/bitcoin-dev/tree/waystone-hashstone).

- `secp521r1`: Schnorr signatures over P-521 (BIP-Schnorr-secp521r1).
- `Signer`, `PublicKey`: keys of the seven key types, any combination of secp256k1, P-521 and SHRINCS.
- `Leaf`, `ScriptTree`: script trees, control blocks and `scriptPubKey`s.
- `SighashCache`: the signature message.
- `verify_key_spend`: the node's rules for inputs that spend a `<key> OP_CHECKSIG` leaf.

It does not depend on `bdk_wallet` or on descriptors.

**Experimental. For test networks only.** The drafts can change, nobody has reviewed this code, and
secret keys are not zeroized. SHRINCS keys are stateful: never sign twice with one counter.
