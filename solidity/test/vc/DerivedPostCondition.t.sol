// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.30;

import { CATValidator } from "../../src/CATValidator.sol";
import { VMCommand } from "../../src/libs/LibValidationVM.sol";
import { ProgramBuilder } from "./ProgramBuilder.sol";
import { TriggerOrderHarness } from "./TriggerOrderHarness.sol";

/**
 * @title DerivedPostConditionTest
 * @notice The golden Limit program on a Base fork, alone and with a balance
 * check after it.
 *
 * A balance check in the signed program reads the wallet's balance after the
 * payout. `entry` pays the outcome to the wallet and then runs the program, so a
 * check of `balanceOf(wallet) >= threshold` counts the payout. The wallet starts
 * with 500 USDC and the floor is 1980 USDC. A check that ran before the payout
 * would read 500 USDC.
 *
 * The compose compiler did not emit the check: no golden fixture holds one, so
 * this suite writes its four commands. The suite therefore proves the order of
 * `entry`, and makes no claim about the bytes the compiler emits for a
 * post-condition.
 */
contract DerivedPostConditionTest is TriggerOrderHarness {
    /// @dev Registers of the balance check. The wallet and the threshold follow
    /// the two params of the golden Limit program. The golden Limit commands use
    /// registers 5 to 10, so the scratch registers of the check start at 11.
    uint8 internal constant R_OWNER = 2;
    uint8 internal constant R_THRESHOLD = 3;
    uint8 internal constant R_BALANCE_CALLDATA = 11;
    uint8 internal constant R_BALANCE = 12;
    uint8 internal constant R_ASSERT_CALLDATA = 13;
    uint8 internal constant R_ASSERT_RETURN = 14;

    /// @notice The golden Limit program settles at its expiry.
    function test_limitFixture_settles() external onlyFork {
        settle(loadFixture("limit"), FLOOR, "");
    }

    /// @notice One second after its expiry the golden Limit program does not settle.
    function test_limitFixture_revertsAfterExpiry() external onlyFork {
        settleAfterExpiry(loadFixture("limit"));
    }

    /// @notice A fill that pays the floor settles against a threshold of the
    /// starting balance plus the floor.
    function test_payingTheFloor_settles() external onlyFork {
        settle(limitWithBalanceCheck(PRE_BALANCE + FLOOR), FLOOR, "");
    }

    /// @notice A fill that pays one unit below the floor reverts on the signed
    /// outcome, and the program never runs: the VM receives no call.
    function test_payingBelowTheFloor_revertsBeforeTheProgram() external onlyFork {
        vm.expectCall(VM_ADDR, "", 0);
        settle(
            limitWithBalanceCheck(PRE_BALANCE + FLOOR),
            FLOOR - 1,
            abi.encodeWithSelector(CATValidator.InvalidTokenAmount.selector, FLOOR, FLOOR - 1)
        );
    }

    /// @notice With a threshold one unit above the starting balance plus the floor,
    /// a fill that pays the floor reverts on the balance check. The first argument
    /// of the error is the balance the program read: the starting balance plus the
    /// payout.
    function test_thresholdAboveBalance_revertsOnPostCondition() external onlyFork {
        settle(
            limitWithBalanceCheck(PRE_BALANCE + FLOOR + 1),
            FLOOR,
            validationFailed(ASSERT_GTE_FAILED, PRE_BALANCE + FLOOR, PRE_BALANCE + FLOOR + 1)
        );
    }

    /// @notice The balance check runs after the golden Limit commands. One second
    /// after the expiry, with a threshold that the balance does not reach, the
    /// fill reverts on the expiry and not on the balance check.
    function test_expiredAndBelowThreshold_revertsOnExpiry() external onlyFork {
        settleAfterExpiry(limitWithBalanceCheck(PRE_BALANCE + FLOOR + 1));
    }

    /// @notice The golden Limit order with the check
    /// `USDC.balanceOf(wallet) >= threshold` after its commands. The wallet and the
    /// threshold follow the order's params.
    ///
    /// The two extra params move the registers that the validator fills: account,
    /// spent and paid are registers 4, 5 and 6 here. The golden Limit commands
    /// overwrite register 6, and name register 5 only as the value register of a
    /// `STATICCALL`, which takes no value. No command reads the three values. The
    /// two calls of the check name register 0 as their value register for the same
    /// reason, as `rateProgram` in `IntegrationV2.t.sol` does.
    function limitWithBalanceCheck(
        uint256 threshold
    ) internal view returns (TriggerOrder memory order) {
        order = loadFixture("limit");
        bytes32[] memory limitParams = order.params;
        VMCommand[] memory limitProgram = order.program;
        assertEq(limitParams.length, R_OWNER, "the check's registers assume the two params of the Limit program");

        order.params = new bytes32[](R_THRESHOLD + 1);
        for (uint256 i; i < limitParams.length; ++i) {
            order.params[i] = limitParams[i];
        }
        order.params[R_OWNER] = bytes32(uint256(uint160(wallet)));
        order.params[R_THRESHOLD] = bytes32(threshold);

        uint256 n = limitProgram.length;
        order.program = new VMCommand[](n + 4);
        for (uint256 i; i < n; ++i) {
            order.program[i] = limitProgram[i];
        }
        order.program[n] = VMCommand({
            op: ProgramBuilder.OP_CALLDATA_BUILD,
            data: ProgramBuilder.packCallDataBuild(
                ProgramBuilder.SEL_BALANCE_OF, R_BALANCE_CALLDATA, abi.encodePacked(ProgramBuilder.bpStatic(R_OWNER))
            )
        });
        order.program[n + 1] = VMCommand({
            op: ProgramBuilder.OP_CALL,
            data: ProgramBuilder.packCall(
                BASE_USDC, ProgramBuilder.CALLTYPE_STATICCALL, R_BALANCE, R_BALANCE_CALLDATA, 0
            )
        });
        order.program[n + 2] = VMCommand({
            op: ProgramBuilder.OP_CALLDATA_BUILD,
            data: ProgramBuilder.packCallDataBuild(
                ProgramBuilder.SEL_ASSERT_GTE,
                R_ASSERT_CALLDATA,
                abi.encodePacked(ProgramBuilder.bpStatic(R_BALANCE), ProgramBuilder.bpStatic(R_THRESHOLD))
            )
        });
        order.program[n + 3] = VMCommand({
            op: ProgramBuilder.OP_CALL,
            data: ProgramBuilder.packCall(
                INVARIANT_CHECKER, ProgramBuilder.CALLTYPE_STATICCALL, R_ASSERT_RETURN, R_ASSERT_CALLDATA, 0
            )
        });
    }
}
