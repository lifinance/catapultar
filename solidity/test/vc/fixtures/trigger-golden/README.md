# Golden trigger programs (`limit.json`, `stop-loss.json`, `take-profit.json`)

Each file holds one validation program that LI.FI's compose compiler emits for a
trigger order on Base, with the params the order commits to. The files are
copies. The compose compiler's golden test owns them and checks them against
the compiler's output. Never hand-edit a file here.

## Source

- Repository: `lifinance/Yggdrasil`
- Directory: `ts/packages/compose-core/test/validation/__fixtures__/trigger-golden/`
- Copied from `main` at commit `b64a3fa5d8e0f56164ee11b50034d5a0df9d186e`. The
  files last changed in commit `53390fff504bdd4f135a24a90c5cbda7027197b9`.

| File               | SHA-256                                                            |
| ------------------ | ------------------------------------------------------------------ |
| `limit.json`       | `01e0a04c9b2c1de6f2ee753c7c8ed39e245831e195054bda0edc4b7112cf8172` |
| `stop-loss.json`   | `b96801da66330c21c7b18d63625143ef6a20f70efe1ba12c60b6dfdb82cc61b7` |
| `take-profit.json` | `f90648774e95ee9025f5c974ca7b141b4f229d0c80439636279eb30cb3f8925f` |

Run `shasum -a 256 test/vc/fixtures/trigger-golden/*.json` from `solidity/` to
check a copy.

## What a file holds

- `chainId`: `8453`. The two price programs name the ETH/USD feed on Base, so
  they run only on Base. The loader rejects a file for another chain.
- `validationProgram`: `abi.encode(VMCommand[])`, the bytes the compiler sends
  on the wire. `CATValidatorV2` hashes these bytes into the signed constraint.
- `params`: the committed params, one 32-byte word each. They are registers
  `0 .. params.length - 1` of the register file `params ++ [account] ++ spent
  ++ paid` that `CATValidatorV2` builds (see `../hash-parity/README.md`).
- `expiresAtMs`: the expiry of the order in milliseconds. The last param holds
  the same instant in seconds (`1796428800`).
- `triggerCount`: the number of assertions in the program.

## What each program asserts

Every assertion is a `STATICCALL` to the InvariantChecker
(`0xe450D45C03745909e08B5C46A87016c33F16a4A6`). The price is `latestAnswer()` of
the Chainlink ETH/USD feed on Base
(`0x71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70`, 8 decimals). The time is
`getCurrentBlockTimestamp()` of Multicall3.

| File               | Assertions, in program order                                                    |
| ------------------ | ------------------------------------------------------------------------------- |
| `limit.json`       | time ≤ expiry                                                                   |
| `stop-loss.json`   | price ≤ `2000e8` (param 1); time ≤ expiry                                       |
| `take-profit.json` | price ≥ `3500e8` (param 1); price ≤ `2**255 - 1` (param 2); time ≤ expiry       |

The second assertion of `take-profit.json` is the sign guard. `latestAnswer()`
returns an `int256`, and the InvariantChecker compares unsigned words. A negative
answer is a word above `2**255 - 1`, so without the guard a negative answer
passes `price ≥ 3500e8`.

## Who runs them

- `test/vc/DerivedGte.t.sol`: `take-profit.json`
- `test/vc/DerivedLte.t.sol`: `stop-loss.json`
- `test/vc/DerivedPostCondition.t.sol`: `limit.json`, alone and with a balance
  check that the suite appends

The suites set the block timestamp from `expiresAtMs`, so the fixed expiry
needs no new files as time passes. `solidity/README.md` describes how to run
them.

## How to refresh

Copy the three files from the directory above, unchanged. Update the commit and
the SHA-256 values in this file. Then run the three suites on a Base fork.
