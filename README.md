# btc-fee-guard

Prevent excessive Bitcoin fees in Node.js. `btc-fee-guard` runs a max fee check on a PSBT or a
[bitcoinjs-lib](https://github.com/bitcoinjs/bitcoinjs-lib) transaction right before you sign, so
the mistakes that hand money to a miner throw instead of confirming.

- **Outputs anyone can spend.** A `bc1p…` address with a 20-byte program instead of 32 is not
  Taproot: consensus leaves it without any spending condition. In December 2026 a holder sent
  23.2 BTC (~$1.1M) to five such addresses; a miner took all of it 45 hours later, paying no fee.
  The same goes for undefined witness versions 2–16, empty scripts and bare `OP_TRUE`.
- **Outputs no one can ever spend.** Witness v0 programs of the wrong length, value sent to `OP_RETURN`.
- **Absurd fees.** A forgotten change output, an amount typed into the fee field, satoshis
  confused with BTC. Paxos once paid 19.8 BTC to move about $2,000.

Zero configuration, one small dependency (`@noble/hashes`), works in Node and the browser,
and reads bitcoinjs-lib `Psbt` objects (v6 and v7) without depending on it.

```sh
npm install btc-fee-guard
```

Releases are built by GitHub Actions and published through npm Trusted Publishing, then approved
by a maintainer with 2FA before they go public. No long-lived npm token exists for this package.

## With bitcoinjs-lib

```ts
import { assertSafePsbt } from 'btc-fee-guard';

assertSafePsbt(psbt, { changeAddresses: [myChangeAddress] }); // throws FeeGuardError
psbt.signAllInputs(keyPair);
```

### How it complements `setMaximumFeeRate()`

bitcoinjs-lib already has a fee check, and you should keep it on. `psbt.extractTransaction()` throws
when the fee rate reaches the maximum: 5,000 sat/vB by default, or the value you pass to
`psbt.setMaximumFeeRate()`. That is a limit on the *rate*, checked after signing, and
`extractTransaction(true)` skips it. `btc-fee-guard` covers what a rate limit cannot see:

| | bitcoinjs-lib | btc-fee-guard |
|---|---|---|
| When it runs | `extractTransaction()`, after finalizing | Any time the input values are known, including before signing |
| Fee rate | Yes, 5,000 sat/vB by default | Yes, 1,000 sat/vB by default, only if you pass `vsize` |
| Total fee in BTC | No | Yes, 0.01 BTC by default |
| Fee as a share of the payment | No | Yes, 5% by default |
| Hint about missing change | No | Yes, as a warning when a fee rule fails |
| Output scripts anyone can spend | No | Yes |

Example: 100 inputs, a forgotten change output and a 0.3 BTC fee come to about 4,400 sat/vB. The
default bitcoinjs-lib limit lets it through; the total-fee rule here does not. Use both:

```ts
psbt.setMaximumFeeRate(500);                                  // sat/vB, checked on extract
assertSafePsbt(psbt, { changeAddresses: [myChangeAddress] }); // total fee, share, outputs
psbt.signAllInputs(keyPair);
psbt.finalizeAllInputs();
const tx = psbt.extractTransaction();
```

## With anything else

```ts
import { assertSafeTransaction, checkAddress } from 'btc-fee-guard';

checkAddress('bc1p…42 chars');
// { type: 'anyone_can_spend', safe: false,
//   reason: 'Witness version 1 program of 20 bytes instead of 32: this is not Taproot, and anyone can spend it.' }

const result = assertSafeTransaction({
  inputs: [{ value: 50_000_000 }],
  outputs: [
    { address: recipient, value: 10_000_000 },
    { address: change, value: 39_995_000, isChange: true },
  ],
  vsize: 154, // optional: enables the fee-rate rule
});
// result.fee === 5000, result.feeRate ≈ 32.5
```

`checkTransaction` returns the same result without throwing: `{ ok, fee, feeRate, sent, change, outputs, issues }`.

## Rules

| Code | Severity | When |
|---|---|---|
| `unsafe_output` | error | Output anyone can spend, no one can ever spend, invalid address, wrong network, non-standard script |
| `burned_value` | error | Value sent to `OP_RETURN` |
| `outputs_exceed_inputs` | error | The transaction is invalid |
| `fee_too_high` | error | Fee above `maxFeeSat` (default 0.01 BTC) |
| `fee_rate_too_high` | error | Fee rate above `maxFeeRate` (default 1,000 sat/vB), when `vsize` is given |
| `fee_exceeds_share` | error | Fee above `maxFeeShare` (default 5%) of the amount sent to others, once the fee is over `shareFloorSat` (20,000 sats) |
| `missing_change` | warning | A fee rule failed and there is no change output |
| `round_fee` | warning | Fee is a round multiple of 0.01 BTC |
| `fee_equals_output` | warning | Fee equals one of the output values |
| `dust_output` | warning | Output below `dustSat` (default 330) |

Override any limit per call: `assertSafeTransaction({ ..., policy: { maxFeeSat: 5_000_000 } })`.
Pay-to-anchor (`OP_1 <4e73>`) outputs are anyone-can-spend by design and are not flagged.

## Need more than a library?

If your company builds and signs Bitcoin transactions in its own code — an exchange, a payment
processor, a custody or inscription service — we audit the path from "build" to "broadcast" and
wire these checks in where they belong: [all-about-it.net/btc-fee-guard](https://all-about-it.net/btc-fee-guard/).

## License

MIT
