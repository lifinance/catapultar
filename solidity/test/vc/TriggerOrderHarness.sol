// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.30;

import { IERC20 } from "forge-std/src/interfaces/IERC20.sol";

import { CATValidatorV2 } from "../../src/CATValidatorV2.sol";
import { AllowanceSpend, Outcome } from "../../src/libs/LibExecutionConstraint.sol";
import { ExecutionBinding } from "../../src/libs/LibExecutionConstraintV2.sol";
import { VMCommand } from "../../src/libs/LibValidationVM.sol";
import { MockSwap } from "./IntegrationV2.t.sol";
import { VcTestBase } from "./VcTestBase.sol";

/**
 * @title TriggerOrderHarness
 * @notice Settles a golden trigger program from `fixtures/trigger-golden/`
 * through `CATValidatorV2.entry` on a Base fork. The compose compiler derives
 * each program from a trigger order, which gives the `Derived*` suites their
 * name. The order is the same in every suite: a wallet sells 1 WETH for at least
 * 1980 USDC, paid to the wallet. The wallet signs the program and the params that
 * the fixture holds, so the program that runs on the canonical VM is the one the
 * compose compiler emitted.
 *
 * The Chainlink answer is mocked, so a test chooses the price. Every other
 * contract the program calls is the one deployed on Base.
 *
 * Every test skips when `VC_BASE_RPC_URL` is unset.
 */
abstract contract TriggerOrderHarness is VcTestBase {
    address internal constant BASE_WETH = 0x4200000000000000000000000000000000000006;
    address internal constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    /// @dev Chainlink ETH/USD on Base, 8 decimals. The golden programs read its `latestAnswer()`.
    address internal constant BASE_ETH_USD_FEED = 0x71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70;

    /// @dev The WETH the wallet sells.
    uint256 internal constant SELL = 1 ether;
    /// @dev The least USDC the signed outcome accepts.
    uint256 internal constant FLOOR = 1980e6;
    /// @dev The USDC the wallet holds before the order settles.
    uint256 internal constant PRE_BALANCE = 500e6;
    uint256 internal constant NONCE = 1;

    CATValidatorV2 internal validator;
    MockSwap internal swap;
    address internal wallet;
    uint256 internal walletKey;
    address internal executor;

    /// @dev What a fixture commits an order to.
    struct TriggerOrder {
        VMCommand[] program;
        bytes32[] params;
        /// @dev Seconds. The program rejects a later block timestamp.
        uint256 expiresAt;
    }

    function forkTarget() internal pure override returns (string memory rpcEnv, uint256 chainId) {
        return ("VC_BASE_RPC_URL", 8453);
    }

    function setUp() external {
        forkIfConfigured();
        if (!hasForkRpc()) return;
        validator = new CATValidatorV2(VM_ADDR);
        swap = new MockSwap();
        // Both addresses are the same in every Foundry test, so they can hold tokens on the live chain.
        deal(BASE_USDC, address(validator), 0);
        deal(BASE_WETH, address(swap), 0);
        (wallet, walletKey) = makeAddrAndKey("vc/wallet");
        executor = makeAddr("vc/executor");
        deal(BASE_WETH, wallet, SELL);
        deal(BASE_USDC, wallet, PRE_BALANCE);
        vm.prank(wallet);
        IERC20(BASE_WETH).approve(address(validator), SELL);
    }

    /// @notice Reads `trigger-golden/<name>.json`. The program is decoded from the
    /// fixture's bytes and must encode back to the same bytes, so the hash the
    /// wallet signs is the hash of the compiler's wire encoding.
    function loadFixture(
        string memory name
    ) internal view returns (TriggerOrder memory order) {
        string memory json = readFixture(string.concat("trigger-golden/", name, ".json"));
        assertEq(vm.parseJsonUint(json, ".chainId"), block.chainid, "fixture is for another chain");
        bytes memory wire = vm.parseJsonBytes(json, ".validationProgram");
        order.program = abi.decode(wire, (VMCommand[]));
        assertEq(abi.encode(order.program), wire, "program does not encode back to the fixture bytes");
        order.params = vm.parseJsonBytes32Array(json, ".params");
        order.expiresAt = vm.parseJsonUint(json, ".expiresAtMs") / 1000;
    }

    /// @notice Makes the ETH/USD feed answer `answer` (8 decimals).
    function mockAnswer(
        int256 answer
    ) internal {
        vm.mockCall(BASE_ETH_USD_FEED, abi.encodeWithSignature("latestAnswer()"), abi.encode(answer));
    }

    /// @notice `settleAt` the last second the order accepts. The fixture's expiry
    /// is a fixed instant, so the fork's own clock is not usable.
    function settle(
        TriggerOrder memory order,
        uint256 payout,
        bytes memory expectedRevert
    ) internal {
        settleAt(order.expiresAt, order, payout, expectedRevert);
    }

    /// @notice One second after its expiry, a fill of `order` that pays the floor
    /// must revert on the expiry assertion of the program.
    function settleAfterExpiry(
        TriggerOrder memory order
    ) internal {
        uint256 late = order.expiresAt + 1;
        settleAt(late, order, FLOOR, validationFailed(ASSERT_LTE_FAILED, late, order.expiresAt));
    }

    /// @notice At block timestamp `timestamp`, the executor settles `order` with a
    /// fill that pays `payout` USDC.
    /// With empty `expectedRevert` the order must settle: the VM runs the program
    /// once, the wallet's WETH is in the fill contract, the payout is in the wallet
    /// and the nonce is spent. Otherwise `entry` must revert with exactly
    /// `expectedRevert` and leave the wallet untouched.
    function settleAt(
        uint256 timestamp,
        TriggerOrder memory order,
        uint256 payout,
        bytes memory expectedRevert
    ) internal {
        vm.warp(timestamp);

        AllowanceSpend[] memory allowances = new AllowanceSpend[](1);
        allowances[0] = AllowanceSpend({ token: BASE_WETH, allocated: SELL, spend: SELL });
        Outcome[] memory outcomes = new Outcome[](1);
        outcomes[0] = Outcome({ token: BASE_USDC, amount: FLOOR, destination: wallet });
        deal(BASE_USDC, address(swap), payout);

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(
            walletKey,
            constraintDigest(
                validator.DOMAIN_SEPARATOR(),
                allowances,
                outcomes,
                executor,
                NONCE,
                hashProgram(order.program),
                hashParams(order.params)
            )
        );
        bytes memory signature = abi.encodePacked(r, s, v);
        bytes memory fill = abi.encodeCall(MockSwap.fill, (BASE_USDC, address(validator), payout));
        ExecutionBinding memory unbound = ExecutionBinding({ executionTarget: address(0), payloadHash: bytes32(0) });

        bool settles = expectedRevert.length == 0;
        if (settles) vm.expectCall(VM_ADDR, "", 1);
        else vm.expectRevert(expectedRevert);
        vm.prank(executor);
        validator.entry(
            address(swap), fill, wallet, NONCE, allowances, outcomes, unbound, order.program, order.params, signature
        );

        assertEq(IERC20(BASE_WETH).balanceOf(wallet), settles ? 0 : SELL, "wallet WETH");
        assertEq(IERC20(BASE_WETH).balanceOf(address(swap)), settles ? SELL : 0, "fill WETH");
        assertEq(IERC20(BASE_USDC).balanceOf(wallet), settles ? PRE_BALANCE + payout : PRE_BALANCE, "wallet USDC");
        assertEq(validator.spentNonces(wallet, NONCE), settles, "nonce");
    }
}
