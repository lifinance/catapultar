## Catapultar

Catapultar is an optimised smart account primarily intended to be used as a batch or scheduled executor. It consists of a base template — [`Catapultar.sol`](./src/Catapultar.sol) — and a proxy factory — [`CatapultarFactory.sol`](./src/CatapultarFactory.sol) — to aid with the deployment of various versions of proxies.

It is based on Solady's [`ERC7821.sol`](https://github.com/vectorized/solady/blob/main/src/accounts/ERC7821.sol) for efficient portable batch execution.

### Design Goal

A smart contract account that can be used to scale a transaction dispatch environment without relying on nonce spamming while still working as a minimal SCA for an end user. It should provide durable double-spend protection ensuring dispatched transactions are not nefariously nor accidentally executed twice.

The smart contract account should also be usable in a custodianless flow where someone wants to execute a complex action on behalf of a user.

To scale a transaction dispatch environment, execution mode `0x01010000000078210001` can be used. It is a once-callable, revert-ignoring batch call. It allows a set of transactions to be executed in single call with no call blocking others.

To provide durable double-spend protections, execution mode `0x01000000000078210001` can be used. It is a once-executable, revert-raising batch call. It allows a set of transaction to be executed conditionally.

Both execution modes can be combined with an outer signed `0x01010000000078210001` calling itself allowing for a one-time callable batch with inner unsigned `0x01000000000078210001` allowing for safe re-tryable transactions. A transaction dispatch service can maintain a list of `0x01000000000078210001`s. Once the transaction executor is available, all outstanding `0x01000000000078210001`s can be executed through a single `0x01010000000078210001`.

The smart account can be deterministically deployed with a pre-configured call. This allows for token deliveries or action delegation to an address where the smart account can later be deployed to and the embedded action can be executed.

#### Smart Account Tradeoffs

Smart accounts are built for efficiency; To be used on Ethereum gas costs have to be kept minimal. As a result, feature space of the account is limited. Below a table comparing popular smart accounts can be found:

| Feature                         |  Catapultar   | Ithaca account (Porto) |  Biconomy Nexus   | Zerodev Kernel |
| ------------------------------- | :-----------: | :--------------------: | :---------------: | :------------: |
| Multiple Keys                   |       1       |          Yes           | Yes (K1Validator) |  With Module   |
| Multiple Signatures             |      No       |           No           |    With Module    |  With Module   |
| Call Batching                   |   ERC-7821*   |        ERC-7821        |     ERC-7821      |    ERC-7821    |
| Call Batching (Ignore failures) |      Yes      |           No           |        No         |  With Module   |
| Nonces                          | Permit2 style |       4337 style       |     ERC-4337      |    ERC-4337    |
| Embed action on deploy          |      Yes      |        Yes-ish         |    With Module    |  With Module   |
| Supports EIP-7702               |      No       |          Yes           |        Yes        |      Yes       |
| Requires EIP-7702               |      No       |          Yes           |        No         |       No       |
| Full Passkey Support            |      Yes      |          Yes           |    With Module    |  With Module   |
| Solady LibZip                   |      Yes      |           No           |        No         |  With Module   |
| Account Deploy                  |    Factory    |   EIP-7702 Delegate    |      Factory      |    Factory     |
| Permissionless chain deploy     |      Yes      |          Yes           |        Yes        |      Yes       |
| Account Init                    |     ~117k     |   EIP-7702 Delegate    |  More expensive   | More expensive |
| Modular (ERC-7579)              |      No       |           No           |        Yes        |      Yes       |

#### EIP-7702

Catapultar currently does not support EIP-7702, even though it would provide significant advantages. Using something like PREP or briefly generating a private key to initialize an account would substantially reduce account creation costs. However, this would require core changes to the codebase.

In general, there are two main approaches to implementing EIP-7702 support for smart account creation:

- **Disposed Private Key:**
  Generate a private key that is immediately disposed of after signing an EIP-7702 authorization. This approach allows signing more than just the authorization—for example, an initial (embedded) transaction—without requiring user input. Additionally, the address can be determined before generating a passkey, allowing the passkey to be named according to the address.

- **[Provably Rootless EIP-7702 Proxy](https://blog.biconomy.io/prep-deep-dive/):**
  Create an EIP-7702 authorization and set the signature as the account initialization data. Most well-formed random signatures are valid for a corresponding account. This EIP-7702 authorization signature for a random account acts as a proxy for a specific implementation. Furthermore, the initialization call can be enforced by validating the signature on-chain. This results in significantly lower account deployment costs and a provably secure technique. Unfortunately, EIP-7702 is not yet supported on most networks.

#### Catapultar Usage Note

- To simulate dual mode transaction, mode `0x01000000000078210001` transactions can be submitted to the relevant proxy using the context of `msg.sender === proxy`.
- Catapultar contains no gas controls. If dual mode transactions are used, gas controls should be handled off-chain. Gas-spending untrusted contracts should be executed individually.
- For gas preflight, mode `0x01020000000078210001` can be used to skip ordinary reverts while re-raising OOG-like failures as `EstimateGasStarved(uint256)`. Failures are classified by the gas remaining in the executing frame: a failure that leaves the frame below the starvation threshold (262,144 gas) is treated as out-of-gas and re-raised, and a child frame's `EstimateGasStarved` is bubbled unchanged regardless of remaining gas; any other failure is skipped. This should primarily be used for simulation or with RPC state/code overrides.
- Catapultar contains no calldata manipulation. Injection of `erc20::balanceOf()` or similar manipulations should be on external contracts.
- Catapultar does not support external delegate calls. Delegate calls are dangerous, particularly for upgradeable contracts. They can change the owner of Catapultar but also the implementation of a proxy (ERC-1967).

#### Key Features

- **Batch Execution Modes:**
  - Conditional batch: All transactions succeed or all fail. Nonce is only spent on success.
  - Individual batch: Each transaction in the batch is executed independently; failures do not block others. Nonce is always spent.
  - EstimateGas batch: Failures are classified by remaining gas; a failure classified as a logical revert is skipped, while one that leaves the frame below the starvation threshold is re-raised as `EstimateGasStarved(uint256)` to force gas estimators away from OOG-like skip paths.
  - RaiseRevertEstimate batch: The estimation twin of the conditional batch; failures classified as logical reverts bubble their exact revert data and roll the frame back, while starvation is re-raised as `EstimateGasStarved(uint256)`. Used by estimation twins of nested atomic sub-batches.
  - Nested batches: Mix conditional and individual batches for complex workflows.
- **Signature Validation:**
  - Supports ECDSA, ERC-1271, P256, and WebAuth P256 signatures.
  - Implements replay protection: signatures are valid only for a specific account instance.
- **Proxy Deployment Strategies:**
  - Minimal proxy (low cost, non-upgradeable).
  - Upgradeable ERC-1967 proxy (ownership handover, Upgradeable logic).

### Account Deployment

Use the `CatapultarFactory` contract to deploy Catapultar proxies:

- **Minimal Proxy:**

  ```solidity
  factory.deploy(ktp, owner, salt);
  ```

  Deploys a minimal proxy for batch execution.

- **Proxy with Embedded Call:**

  ```solidity
  factory.deployWithDigest(ktp, owner, salt, callsTypeHash, isSignature);
  ```

  Deploys a proxy with a pre-configured allowed call.

- **Upgradeable Proxy:**
  ```solidity
  factory.deployUpgradeable(owner, salt);
  ```
  Deploys an ERC1967 upgradeable proxy. Ownership can be transferred and logic upgraded.

For all deployments, the first 20 bytes of `salt` should be the owner address or zero. For P256 accounts, the first 20 bytes should be the last 20 bytes of the hash of the entire key. Use the `predictDeploy*` functions to precompute addresses before deployment.

| Feature               | Minimal Proxy | Digest Proxy | Upgradeable Proxy |
| --------------------- | :-----------: | :----------: | :---------------: |
| Upgradeable           |      No       |      No      |        Yes        |
| Embedded Call Support |      No       |     Yes      |        No         |
| Ownership Transfer    |      Yes      |     Yes      |        Yes        |
| Gas Cost              |    Lowest     |    Lowest    |      Higher       |

### Execution Modes (ERC-7821)

Catapultar is not `ERC-7821` compatible but it follows `ERC-7821` specification. It supports the following execution modes:

| Execution Mode          | 0x0100....78210001 | 0x0101....78210001 | 0x0102....78210001 | 0x0103....78210001 | 0x0100....78210002 |
| ----------------------- | :----------------: | :----------------: | :----------------: | :----------------: | :----------------: |
| Raise Revert            |        Yes         |         No         |   On starvation    |        Yes         |        Yes         |
| Consume Nonce on Revert |         No         |        Yes         |        Yes         |         No         |         No         |
| Batch of Batches        |         No         |         No         |         No         |         No         |        Yes         |
| OpData Required         |        Yes         |        Yes         |        Yes         |        Yes         |         No         |
| Multi-chain Signed      |        Yes         |        Yes         |        Yes         |        Yes         |     Inherited      |

#### opData

To execute a transaction batch `opData` is required for execution. As a result, mode `0x01000000000000000000` is not supported. `opData` is expected to be formatted in one of two ways:

1. `abi.encodePacked(bytes32(nonce), bytes(signature))` whenever the account is called externally.
2. `abi.encodePacked(bytes32(nonce))` if the account calls itself.

Since `0x01000000000078210002` does not execute a transaction batch but a batch of batches, it does not require `opData`.

#### Execution Models

- **0xXXXX00XXXXXX78210001**: Single-chain signed batch.

  Uses `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)` for the domain separator. This is the standard EIP712 domain separator which includes the chainId. A single-chain signed is only valid for a single chain.

- **0xXXXX01XXXXXX78210001**: Multi-chain signed batch

  Uses `EIP712Domain(string name,string version,address verifyingContract)` which does not include the chainId. This allows for executing a batch of calls on any chain with a deployed account.

- **0x01000000000078210001**: Executing a set of conditional transactions.

  If 1 transaction in a set fails, the entire set should fail. This can allow for retrying the transaction at a later time since the nonce is not spent.

- **0x01010000000078210001**: Executing a set of individual transactions.

  If 1 or more transactions in a set fails, the remaining transactions in the set should be executed. The nonce is always spent.

- **0x01020000000078210001**: Estimating a set of individual transactions.

  If a transaction fails, the frame classifies the failure by the gas it left behind: an OOG consumes nearly all forwarded gas, while a genuine logical revert refunds what it did not spend. A failure that leaves the frame with less than the starvation threshold (262,144 gas) is re-raised as `EstimateGasStarved(uint256)`; any other failure is skipped and its revert data is emitted, and the remaining transactions are executed. A parent EstimateGas frame recognizes the `EstimateGasStarved` selector in a failure's returndata and bubbles it unchanged, so the starvation signal reaches the top-level call from any nesting depth. This is intended to improve gas estimation for expensive doomed calls by rejecting OOG-like skip paths.

  The classification is dependent on the gas returned when the immediate callee returns. A callee that catches an inner out-of-gas and reverts with an ordinary typed error — not spending its entire allocated gas budget — is skipped as a logical revert, so estimation may settle on a value where the inner operation fails cheaply while a higher-gas execution would run a more expensive success path. A callee that swallows the failure and returns success hides starvation entirely — successful calls are never classified.

- **0x01030000000078210001**: Estimating a set of conditional transactions.

  The estimation twin of `0x01000000000078210001`: a failure that leaves the frame below the starvation threshold is re-raised as `EstimateGasStarved(uint256)`; any other failure bubbles its exact revert data and rolls the frame back, exactly like the conditional mode. Used by estimation twins of nested batches so atomic sub-batches keep their on-chain rollback semantics during estimation.

- **0x01000000000078210001 inside 0x01010000000078210001**: Executing a large set of individual transactions containing conditional transactions.

  Each `0x01000000000078210001` batch can be retried in the future if it fails with each `0x01010000000078210001` only being executable once. This allows a batch executor to schedule a set of transaction to be executed. The entire set should be executed individually (`0x01010000000078210001`) but each sub-batch or transaction needs to be executed conditionally (`0x01000000000078210001`).

### Account Signature Validation (ERC-1271)

To validate ERC-1271 signatures against the account, the message hash needs to be rehashed for replay protection.

- Hash your payload as usual (e.g., EIP-712).
- Compute the replay-protected hash:
  ```solidity
  bytes32 replayHash = keccak256(abi.encode(
      keccak256(bytes("Replay(address account,bytes32 payload)")),
      address(account),
      payloadHash
  ));
  ```
- Sign and verify using `::isValidSignature`.

### Nonce Management

Catapultar uses unordered nonces for replay protection. Nonces are stored in a 256 bit index using a 24 byte word: `bytes24(word) | bytes8(index)`. For efficient nonce management, nonces should be spent in each word in its entirety.

Multiple nonces can be invalidated at one time using index masks: `::invalidateUnorderedNonces(word, mask)`.

### Events Reference

Catapultar emits the following events:

- `UnorderedNonceInvalidation(uint256 wordPos, uint256 mask)` — Nonce invalidation.
- `CallReverted(bytes32 extraData, bytes revertData)` — Transaction failure in batch execution.

`extraData` packs execution mode, nonce, and index for identifying failed calls into: `bytes1(executionMode) | bytes23(nonce) | bytes8(index)`.

In particular, if an event is observed then its batch can be identified with the nonce as `extraData[1:24]` and the transaction's index in the batch can be identified using `extraData[24:32]`.

### Integration Example

Batch execution uses a `Call` struct defined as:

```solidity
struct Call {
  address to;
  uint256 value;
  bytes data;
}
```

Each batch is an array of `Call` objects. The mode and nonce are provided as part of the calldata.

```solidity
// Deploy
address proxy = factory.deploy(ktp, owner, salt);

// Prepare batch
Call[] memory calls = new Call[](2);
calls[0] = Call({to: addr1, value: 0, data: data1});
calls[1] = Call({to: addr2, value: 0, data: data2});

// Prepare opData (nonce + signature)
bytes memory opData = abi.encodePacked(nonce, signature);

// Execute (from proxy)
proxy.execute(mode, abi.encode(calls, opData));
```

On chains where calldata is expensive, Catapultar supports Solady's `LibZip::cdFallback()` to compress calldata.

### Stowaway

This proxy implements **[Reednaa's Stowaway](https://github.com/reednaa/stowaway)** to catch stray fallback functions. To make use of Stowaway encode a `ERC7821::execute` call into any bytes field which will be delivered to the account. You can optionally LibZip the call.

### Usage Warnings

When the smart account calls itself, it can bypass security checks on important functions. This feature is used to allow other accounts to execute all functions for a signer. The following have authorization that can be bypassed if called from itself:

- The `execute` endpoint does not require a signature IFF the caller is the SCA.
- The SCA can authorize an upgrade of the underlying SCA if the contract is upgradeable.
- The SCA can upgrade the contract owner.

The only way to have the SCA call itself is through the batch endpoint. The batch endpoint requires a structured signed message but the encoded messages themselves are not structured. It is critical to parse and validate that **ALL** signed batches are legit and safe. Take the following batch:

- Call self, transferOwnership to A.
- Call A
- Call self, transferOwnership to original owner.

If A implements ERC-1271, it can execute **ANY** call it desires on the SCA. Using the above batch, it is possible to:

1. Call A with batch + custom calldata.
2. Store custom calldata in transient storage and set custom calldata as signed (by A).
3. Execute Batch On SCA -> SCA calls A.
4. A calls SCA with custom calldata.
5. SCA will validate the batch by staticcall A, A returns true.
6. Custom calldata will be executed in context of SCA.

Additionally, remember that token allowances are long-lived. If a token allowance is set on a contract, no signature or approval is needed to withdraw tokens.

## Constrained Asset Transaction Validator

The Constrained Asset Transaction Validator is a intent-like contract for validating that a specific asset exchange happened. The CAT Validator validates that the signed token allowances and tokens outcomes are executed accordingly to the signer's requirements but not the execution itself.

Compare to a fully fledged intent system, the system differs by being a permissioned asset centric system:

- No validation of best execution.
- A specific executor is required for each transaction.
- Custom calldata is not included in validator.

The primary design goal is to create a trust-minimized non-custodian conditional asset allowance.

### Usage

Each CAT requires a EIP712 signed `ExecutionConstraint` and standing ERC20 approvals against the validator. The `ExecutionConstraint` specified the constraints which are required to be fulfilled by end of the transaction.

```solidity
struct Allowance {
  address token;
  uint256 amount;
}
struct Outcome {
  address token;
  uint256 amount;
  address destination;
}
struct ExecutionConstraint {
  Allowance[] allowances;
  Outcome[] outcomes;
  address executor;
  uint256 nonce;
}
```

Given a signed `ExecutionConstraint` and standing approvals, `ExecutionConstraint.executor` can call `CATValidator::entry` to execute the transaction.

```solidity
function entry(
  address execTarget,
  bytes calldata execPayload,
  address account,
  uint256 nonce,
  AllowanceSpend[] calldata allowances,
  Outcome[] calldata outcomes,
  bytes calldata signature
) external nonReentrant
```

It is required that you explicitly spend allowances. If the signer receives an uncertain amount, the allocated amount can be set higher than the actual spend. The spend magic value `1 << 255` means the current balance. No allowance magic value exists.

```solidity
struct AllowanceSpend {
  address token;
  uint256 allocated;
  uint256 spend;
}
```

Spent allowance are sent to `execTarget`. The transaction will revert if either `allowance` is less than the `spend` or `account` does not have `spend`.

### Execution

Since `CATValidator` relies on standing approvals, it is unsafe to execute arbitrary calldata from it. Instead, it relies on `CallProxy` to safely execute arbitrary calldata. The address of the proxy is `CATValidator::CALL_PROXY`.

`CATValidator::entry` takes 2 execution parameters: `address execTarget` and `bytes calldata execPayload`. `execTarget` will receive the allowance can be called with exactly `execPayload` from `CATValidator::CALL_PROXY`.

### Constraint

The signed `Outcome`s are validated after the external call: the executor must deliver each `Outcome.token` to `CATValidator` during execution, and the transaction reverts if the validator's balance of a token is less than `Outcome.amount`. The full held balance — including any surplus — is then forwarded to `Outcome.destination` (or the signer if the destination is `address(0)`). Note that fee-on-transfer tokens are charged on both legs: the balance check sees the amount net of the inbound fee, and the outbound forwarding incurs a further fee, so the destination may receive less than `Outcome.amount`.

Each outcome is pushed to its destination inside the settlement transaction, so the destination must accept the payment at that moment: a native destination must be payable, and the token must not be paused or blocklist the validator or the destination. An outcome token must also allow a single transfer of the validator's complete balance and must not charge the sender a fee on top of the transferred amount. A token with a per-transfer cap does not meet this: anyone can send that token to the validator until its balance exceeds the cap, and every settlement in that token then reverts. A failed push reverts the whole settlement, so the escrow keeps its funds, the nonce stays unspent, and the signer's refund constraint remains the recovery route.

### CATValidatorV1_1

[`CATValidatorV1_1`](./src/CATValidatorV1_1.sol) extends `CATValidator`, which gains three `virtual` hooks (`entry`, `_domainNameAndVersion`, `_call`); `script/check-v1-bytecode.sh` pins the base's bytecode, which is unchanged. Its nine-argument `entry` signs an `executionTarget` and a `payloadHash` into the constraint (zero means unconstrained) and publishes `pulled(token)`, the amount the running entry moved out of the signer, and `entryId()` for contracts called during the entry. Its EIP-712 domain version is `"1.1"`, so a v1 signature never verifies on it. `CATValidatorV1_1Tron` is the Tron variant. See [design/cat-validator-v1_1.md](./design/cat-validator-v1_1.md).

### CATValidatorV2: committed validation program

`CATValidatorV2` subclasses `CATValidator` and adds one step after the outcome payment: it runs a validation program, signed into the constraint, on the LI.FI VirtualMachine. The program is the VirtualMachine's `runVM` command array, `VMCommand[]` (`uint8 op`, `bytes32 data`). The constraint commits `keccak256(abi.encode(commands))` (`validationProgramHash`) and `keccak256` of the concatenated 32-byte parameter words (`paramsHash`). Both hashes are derived on-chain from the `validationProgram` and `validationParams` calldata, so the 10-argument `entry` takes the program and params, never the hashes. An empty program commits `bytes32(0)` and settles exactly as v1 without calling the VirtualMachine.

The constraint also commits an `executionTarget` and a `payloadHash`, passed to `entry` as the `ExecutionBinding` struct. Before any transfer, `entry` reverts `TargetNotCommitted` if a nonzero `executionTarget` differs from `execTarget`, and `PayloadNotCommitted` if a nonzero `payloadHash` differs from `keccak256(execPayload)`. Zero means unconstrained: an execute constraint signs `0`/`0` by default, so the executor chooses the fill. A producer that commits one exact fill signs its target and `keccak256(payload)` instead (the TypeScript SDK's `setExecutionBinding`). A refund constraint signs the refund wallet and `keccak256("")`, so an executor can only move its allowances to that wallet.

The program sees a register file of `params ++ [account] ++ spent ++ paid` (123 registers, scratch zeroed).

- `spent[i]` is the amount v1 passed to `transferFrom` for allowance `i`. It equals the escrow's debit only for tokens that debit exactly the transfer amount. A token that charges the sender a fee on top debits more, so a rate check over `spent[i]` understates what the escrow paid.
- `paid[j]` is the gross amount v1 forwarded for outcome `j`, recorded at the moment of each transfer in transient storage through Tstorish. v1 forwards the validator's complete balance, so `paid[j]` includes any balance the validator held before the fill, and a third party can raise that balance by sending tokens to the validator. Compare `paid[j]` only against lower bounds (`>=`). An exact (`==`) or upper-bound (`<=`) check reverts after anyone sends 1 unit; the revert undoes the forwarding and leaves the unit on the validator, so every retry fails the same way.

The program runs after the last outcome push, so it reads external state as destination and token callbacks left it. The program runs under `staticcall` and any failure reverts `ValidationFailed(bytes)`, so the escrow keeps its funds and can refund. The EIP-712 domain version is "2"; the inherited 7-argument `entry` reverts `V1EntryDisabled`. `design/cat-validator-v2.md` records the design and the accepted decisions.

`spent` and `paid` prove that value moved through the validator, not that an application action ran. If an allowance token is also an outcome token and the constraint signs a `0`/`0` binding, the executor can route the pulled allowance straight back to the validator: the floor holds, the registers show the expected flow, the nonce is spent, and no action ran. A bound `executionTarget` alone does not prevent this when the target executes arbitrary calls, and a bound `payloadHash` alone lets the executor send the payload to a contract with different semantics. Sign both to commit the action.

Nonces live in each validator's own storage. Settling nonce `n` on `CATValidatorV2` leaves `n` unspent on `CATValidator`, so a settlement on one validator does not invalidate an approval signed for the other.

`CATValidatorV2` and the current `CATValidator` build require a Cancun-compatible VM. Tstorish falls back to `SSTORE` where `TSTORE` is missing, but the compiler emits `MCOPY` regardless, so the fallback does not extend chain support. `foundry.toml` pins `evm_version = "cancun"`, and `script/deploy.s.sol` reverts `ChainLacksCancun` before deploying `CATValidatorV2` when the target chain's node fails a `TSTORE`/`MCOPY` probe.

`CATValidator` itself only gained `virtual` on `entry`, `_domainNameAndVersion` and `_call`. `script/check-v1-bytecode.sh` proves that its creation bytecode, and therefore its CREATE2 address and audit status, is unchanged against `snapshots/v1-bytecode.json`; CI runs the check on every push.

## Development

### Build

```shell
$ forge build
```

### Test

```shell
$ forge test
```

Two groups of suites under `test/vc/` run against the canonical VirtualMachine on a fork. Each group reads its own RPC variable, and its tests skip when the variable is unset.

| Suites | Fork | Variable |
| --- | --- | --- |
| `IntegrationV2.t.sol`: the committed-program path | Ethereum mainnet | `VC_MAINNET_RPC_URL` |
| `DerivedGte.t.sol`, `DerivedLte.t.sol`, `DerivedPostCondition.t.sol`: the golden trigger programs of the compose compiler (`test/vc/fixtures/trigger-golden/`) through `CATValidatorV2.entry` | Base | `VC_BASE_RPC_URL` |

```shell
$ VC_MAINNET_RPC_URL=https://... VC_BASE_RPC_URL=https://... forge test --match-path 'test/vc/*'
```

CI sets neither variable, so the fork tests skip there. Run them locally when you change `CATValidatorV2`, the suites or the fixtures.

### Audited bytecode check

```shell
$ ./script/check-v1-bytecode.sh            # compare CATValidator and CATValidatorTron with the pin
$ ./script/check-v1-bytecode.sh --update   # deliberate v1 change or toolchain bump only
$ ./script/check-v1-1-bytecode.sh          # compare CATValidatorV1_1 and CATValidatorV1_1Tron with their pin
```

### Coverage

`CATValidatorV1_1` and `CATValidatorV2` need the IR pipeline, so coverage runs with `--ir-minimum`. The two excluded tests assert the optimized build's creation hash and gas.

```shell
$ forge coverage --ir-minimum --no-match-coverage "(script|test)" --no-match-test "(test_reference_is_pinned|test_gas_entry_delta_base_to_v1_1)" [--report lcov]
```

### Deploy

To deploy the script, provide RPC urls in `.env` in the format of: `RPC_URL_<name>`. The name does not matter but when used in the below script, the name is accessed through the `string[]` array. `run` also deploys the IntentExecutor, so it needs `INTENT_EXECUTOR_OWNER` and `INTENT_EXECUTOR_SOLVERS` (see below).

```shell
$ forge script deploy --sig "run(string[])" "[<chains>]" --multi --verify --broadcast
```

`CATValidatorV1_1` is deployed on its own with `deployV1_1`. It needs transient storage (EIP-1153) on the target chain; the script does not check for it, and on a chain without it the broadcast deployment reverts.

```shell
$ forge script deployV1_1 --sig "run(string[])" "[<chains>]" --multi --verify --broadcast
```

#### CATValidatorV2 or IntentExecutor on every Composer chain

`script/deploy-composer.sh` runs `runValidatorV2` (default) or, with `CONTRACT=IntentExecutor`, `runIntentExecutor` on every chain Composer serves, one `forge script` process per chain, all in parallel. Every argument goes to `forge script`; without `--broadcast` forge only simulates. A keystore account gets one password prompt for all chains. Chains without an `RPC_URL_<NAME>` use the develop eRPC, so set `ERPC_SECRET`. Tempo uses the Tempo fork of forge (`FORGE_TEMPO`, default `~/.foundry-tempo/bin/forge`). The header of the script lists every option.

```shell
$ ERPC_SECRET=... ./script/deploy-composer.sh --account deployer --broadcast
$ CHAINS="pharos tempo" ERPC_SECRET=... ./script/deploy-composer.sh --account deployer --broadcast
$ CONTRACT=IntentExecutor INTENT_EXECUTOR_OWNER=0x... INTENT_EXECUTOR_SOLVERS=0x...,0x... \
    ERPC_SECRET=... ./script/deploy-composer.sh --account deployer --broadcast
```

The IntentExecutor only runs a call that one of its solvers authorized. A solver calls `fill(validator, entryData)`: the executor authorizes one execution of the `execPayload` in `entryData`, calls the validator's `entry`, and reverts `CallNotConsumed` unless that `entry` spent the authorization, so a failed fill leaves nothing behind whatever batch the solver runs it in. The validator checks its constraint against its caller, so a constraint filled this way names the IntentExecutor as its executor. `INTENT_EXECUTOR_OWNER` manages the solver set; use a multisig. `INTENT_EXECUTOR_SOLVERS` lists the accounts that call `fill`. Both fold into the CREATE2 init code, so every chain must get the same owner and the same solver list in the same order to share one address. The executor keeps authorizations in transient storage, so the deploy reverts `ChainLacksCancun` on a chain without Cancun. A solver must be an account only its key controls: a permissionless forwarder as a solver (a validator's `CALL_PROXY`, Multicall3, the legacy IntentExecutor) lets anyone call `fill` with any payload. Neither the deploy script nor `setSolver` checks the solver, so review `INTENT_EXECUTOR_SOLVERS` before a deploy and watch the executor's `SolverSet` events.

An ownership handover changes only the owner: every solver stays, and `isSolver` cannot be enumerated on-chain. The outgoing owner completes the handover and can add a solver in the same transaction, so once the incoming owner owns the executor, it rebuilds the solver set from the executor's `SolverSet` events and removes any solver it does not recognise with `setSolver(solver, false)`.

The executor max-approves each `Approval` pair and leaves the allowance in place, so a later fill with the same pair skips the approve. The solver gate does not cover `transferFrom`: a spender that holds an allowance can pull whatever the executor holds at any time, even after the solver that approved it is removed. A fill moves its tokens in and out in one transaction, so only tokens left behind are exposed.

Solvers follow two rules that the executor does not enforce:

- Approve only audited spenders, and prefer immutable ones. A spender that can be upgraded, or that has a bug letting anyone call `transferFrom` through it, can pull the executor's tokens whenever it holds an allowance.
- Keep the executor empty between transactions: list every token a fill can leave behind in `sweepTargets`, and use `executeAndSweepNative` whenever the fill can end with ETH.

After removing a compromised solver with `setSolver(solver, false)`, a remaining solver lists every non-zero allowance of the executor (the tokens' `Approval` events with the executor as owner) and clears each one with a fill whose `calls` contain `token.approve(spender, 0)`.

#### Canonical deployments

Each contract below has the same address on Ethereum (1), Optimism (10), BSC (56), Polygon (137), HyperEVM (999), Pharos (1672), Tempo (4217), Robinhood (4663), Arc (5042), Base (8453), Plasma (9745), Arbitrum (42161), and Avalanche (43114). Both IntentExecutors were built from `74df47c`.

| Contract             | Address                                      | Constructor `owner` | Constructor `solvers` | Solvers (on-chain, Ethereum, 2026-11-18) |
| -------------------- | -------------------------------------------- | ------------------- | --------------------- | ---------------------------------------- |
| IntentExecutor, dev  | `0xD6552aF70ffa577166d98d120137D4Ad4d8d821d` | `0x7Fb7C22d4a4Ff9DCff0eaa8B534cDF98488b4aa3` | `[0x7Fb7C22d4a4Ff9DCff0eaa8B534cDF98488b4aa3]` | `0x7Fb7C22d4a4Ff9DCff0eaa8B534cDF98488b4aa3`, `0xA84b6BE6Af0750916074f1e43E0b94358681dCC6` |
| IntentExecutor, prod | `0xd0D4d0c8a03029cb434868CaDc81c9500A7f0468` | `0x7Fb7C22d4a4Ff9DCff0eaa8B534cDF98488b4aa3` | `[0xc6b9743624Faa056eDB7C57B35F2937155C0e425]` | `0xc6b9743624Faa056eDB7C57B35F2937155C0e425` |
| CATValidatorV2       | `0x96942258dEaDfD17820C8BEf19D7CbABC1A491A8` | —                   | —                     | —                                        |

The address depends on the constructor arguments, not on the current owner or solver set. To put an IntentExecutor on a new chain at the same address, deploy it with the constructor `owner` and `solvers` above. Then repeat the later changes on that chain: the `setSolver` calls that produced the current solver set, and any ownership handover. The current solvers come from the executor's `SolverSet` events, confirmed with `isSolver`.

## License Notice

This project is licensed under the **[GNU Lesser General Public License v3.0 only (LGPL-3.0-only)](/LICENSE)**.

It also uses the following third-party libraries:

- **[Solady](https://github.com/Vectorized/solady)** – Licensed under the [MIT License](https://opensource.org/licenses/MIT)
- **[Permit2](https://github.com/Uniswap/permit2)** – Licensed under the [MIT License](https://opensource.org/licenses/MIT)
- **[Stowaway](https://github.com/reednaa/stowaway)**

Each library is included under the terms of its respective license. Copies of the license texts can be found in their source files or original repositories.

When distributing this project, please ensure that all relevant license notices are preserved in accordance with their terms.
