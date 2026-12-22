// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.30;

import { Test } from "forge-std/src/Test.sol";

import { CATValidatorV2 } from "../../src/CATValidatorV2.sol";
import { AllowanceSpend, Outcome } from "../../src/libs/LibExecutionConstraint.sol";
import { VMCommand } from "../../src/libs/LibValidationVM.sol";
import { V2ConstraintDigest } from "../helpers/V2ConstraintDigest.sol";

/**
 * @title Validation-program test base
 * @notice Shared plumbing for the CATValidatorV2 suites under `test/vc/`: the
 * canonical platform addresses, access to the fixtures in `test/vc/fixtures/`,
 * the fork gate, and an EIP-712 encoding of the V2 constraint
 * written independently of `LibExecutionConstraintV2`.
 *
 * Fixtures are the source of truth: if a test and a fixture disagree, the
 * fixture wins.
 */
abstract contract VcTestBase is Test {
    /// @dev Canonical deterministic v1.2 deployments, identical on every supported
    /// chain (`deployments/v1.2.json` in the VirtualMachine sources). The deploy
    /// script points CATValidatorV2 at the same VM.
    address internal constant VM_ADDR = 0xA9f22b951d5A9CBBD0eC8d2741EA44BFDD2D11fd;
    address internal constant INVARIANT_CHECKER = 0xe450D45C03745909e08B5C46A87016c33F16a4A6;
    address internal constant ARITHMETIC_PROCESSOR = 0x0DC20AF039443DC9A8a193f0f42F0AF2Ea611e8a;

    /// @dev Ethereum mainnet tokens. The uc1 fixture program bakes USDC into its
    /// commands; the rate program settles WETH.
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;
    address internal constant USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;

    string internal constant HASH_PARITY_VECTORS = "hash-parity/vectors.json";

    /// @dev InvariantChecker `error AssertGteFailed(uint256 a, uint256 b)` and
    /// `error AssertLteFailed(uint256 a, uint256 b)`.
    bytes4 internal constant ASSERT_GTE_FAILED = bytes4(keccak256("AssertGteFailed(uint256,uint256)"));
    bytes4 internal constant ASSERT_LTE_FAILED = bytes4(keccak256("AssertLteFailed(uint256,uint256)"));

    /// @notice The revert of `entry` when the program fails on InvariantChecker
    /// error `selector(a, b)`.
    function validationFailed(
        bytes4 selector,
        uint256 a,
        uint256 b
    ) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(CATValidatorV2.ValidationFailed.selector, abi.encodeWithSelector(selector, a, b));
    }

    /// @notice Root of the fixtures, relative to the Foundry project root.
    function fixturesDir() internal pure returns (string memory) {
        return "test/vc/fixtures/";
    }

    function readFixture(
        string memory relPath
    ) internal view returns (string memory json) {
        return vm.readFile(string.concat(fixturesDir(), relPath));
    }

    /// @notice Length of the JSON array at `arrayPath` (stdJson has no direct
    /// length read for arrays of objects).
    function jsonArrayLength(
        string memory json,
        string memory arrayPath
    ) internal view returns (uint256 count) {
        while (vm.keyExistsJson(json, string.concat(arrayPath, "[", vm.toString(count), "]"))) ++count;
    }

    /* ─────────────────────────── fork gate
    ─────────────────────────── */

    /// @notice The chain a suite forks: the environment variable that holds its
    /// RPC URL, and its chain id. Ethereum mainnet unless the suite overrides it.
    function forkTarget() internal pure virtual returns (string memory rpcEnv, uint256 chainId) {
        return ("VC_MAINNET_RPC_URL", 1);
    }

    function forkRpcUrl() internal view returns (string memory) {
        (string memory rpcEnv,) = forkTarget();
        return vm.envOr(rpcEnv, string(""));
    }

    function hasForkRpc() internal view returns (bool) {
        return bytes(forkRpcUrl()).length != 0;
    }

    /// @notice Forks the suite's chain at the latest block when its RPC variable
    /// is set, and checks the chain id and that the canonical VM is deployed there,
    /// so a wrong RPC fails loudly instead of producing empty-code reverts. A no-op
    /// otherwise.
    function forkIfConfigured() internal {
        if (!hasForkRpc()) return;
        vm.createSelectFork(forkRpcUrl());
        (string memory rpcEnv, uint256 chainId) = forkTarget();
        require(
            block.chainid == chainId,
            string.concat("VcTestBase: ", rpcEnv, " is not an RPC of chain ", vm.toString(chainId))
        );
        require(VM_ADDR.code.length != 0, "VcTestBase: no VirtualMachine code at the canonical address");
    }

    /// @notice Skips the test, so CI without the RPC secret stays green.
    modifier onlyFork() {
        if (!hasForkRpc()) {
            (string memory rpcEnv,) = forkTarget();
            vm.skip(true, string.concat(rpcEnv, " unset"));
            return;
        }
        _;
    }

    /* ─────────────────────────── V2 constraint digest
    ─────────────────────────── */

    /// @notice The V2 digest of an execute constraint (unbound: zero `executionTarget`
    /// and `payloadHash`) under `validator`'s domain, encoded without
    /// `LibExecutionConstraintV2`, so a drift in the library fails the settlement.
    function constraintDigest(
        bytes32 domainSeparator,
        AllowanceSpend[] memory allowances,
        Outcome[] memory outcomes,
        address executor,
        uint256 nonce,
        bytes32 validationProgramHash,
        bytes32 paramsHash
    ) internal pure returns (bytes32) {
        return V2ConstraintDigest.unbound(
            domainSeparator, allowances, outcomes, executor, nonce, validationProgramHash, paramsHash
        );
    }

    /// @notice `keccak256` of the ABI-encoded command array, `bytes32(0)` when empty.
    function hashProgram(
        VMCommand[] memory program
    ) internal pure returns (bytes32) {
        return program.length == 0 ? bytes32(0) : keccak256(abi.encode(program));
    }

    /// @notice `keccak256` of the concatenated words, `bytes32(0)` when empty.
    function hashParams(
        bytes32[] memory params
    ) internal pure returns (bytes32) {
        if (params.length == 0) return bytes32(0);
        bytes memory buffer;
        for (uint256 i; i < params.length; ++i) {
            buffer = abi.encodePacked(buffer, params[i]);
        }
        return keccak256(buffer);
    }
}
