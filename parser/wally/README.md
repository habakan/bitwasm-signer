# The plan from libwally-core

`parser.c` builds the same `plan_t` as `parser/c`, but takes the PSBT apart with
[libwally-core](https://github.com/ElementsProject/libwally-core)'s parser instead of ours. Which inputs
and outputs get a key, and when, is the C's policy rewritten over libwally's structs. Only
`parser_parse` is here: no finalize, no UR. It exists to compare against, not to ship.

```
make wally-parser-deps   # libwally-core at its pinned commit
make check-wally-plan    # accept/reject and the whole plan, against build/parser.wasm
```

The C and Rust parsers share an author, so comparing them can miss a misreading that both made.
libwally has other authors and is what Jade signs with.

## What the comparison found

Over the 157 vectors with three fingerprints each, and 20,000 mutated PSBTs, every PSBT that both
accept gives the same 13,368-byte plan.

- **A committed vector was malformed.** `own_p2tr_change_with_tree.psbt` carried `c0 00 20` as its
  output's TAP_TREE: depth 192, above BIP371's 128, and a 32-byte script that is not there. The C and
  the Rust only check that the value is not empty. The vector now holds a valid one-leaf tree.
- **libwally alone rejects about 3,000 of the 20,000 mutated PSBTs**, and no case goes the other
  way. Nearly all are checks this design leaves to the signer: public keys not on the curve,
  signatures that are not DER, and amounts above 21 million BTC, which `signer/core.c` refuses
  against `MAX_MONEY`. The rest are key types the C reads as unknown and skips.

Two differences are reconciled in `parser.c` rather than counted: a transaction with no inputs, which
the C rejects because it cannot tell one from a segwit marker, and bytes after the last output map,
which `wally_psbt_from_bytes` ignores unless given `WALLY_PSBT_PARSE_FLAG_COMPLETE`.

## What it costs

| | C | libwally |
|---|---|---|
| module | 17.9 KB | 146.6 KB |
| memory | 192 KB, never allocates | 1 MB fixed, of which malloc takes what it needs |

libwally allocates the parsed PSBT, so the memory is fixed rather than growable: past it, malloc fails
and the parse is rejected. Every vector parses in 192 KB, but none is near the 32 KB input limit, so
1 MB is a margin, not a measurement.

libwally does not record whether `PSBT_IN_SIGHASH_TYPE` was present, so an explicit `0` reads as
absent. No vector has one.
