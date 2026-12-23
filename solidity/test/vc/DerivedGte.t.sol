// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.30;

import { TriggerOrderHarness } from "./TriggerOrderHarness.sol";

/**
 * @title DerivedGteTest
 * @notice The golden Take Profit program on a Base fork: the order settles only
 * when the ETH/USD answer is at least the strike of 3500 USD. The program also
 * holds a sign guard, `answer <= 2**255 - 1`, which
 * `fixtures/trigger-golden/README.md` explains.
 */
contract DerivedGteTest is TriggerOrderHarness {
    /// @notice A negative answer does not settle the order. The revert names the
    /// sign guard: the answer as an unsigned word against `2**255 - 1`.
    function test_negativeAnswer_revertsOnGuard() external onlyFork {
        mockAnswer(-5);
        settle(
            loadFixture("take-profit"),
            FLOOR,
            validationFailed(ASSERT_LTE_FAILED, uint256(int256(-5)), uint256(type(int256).max))
        );
    }

    /// @notice An answer above the strike settles the order.
    function test_aboveStrike_settles() external onlyFork {
        mockAnswer(3600e8);
        settle(loadFixture("take-profit"), FLOOR, "");
    }

    /// @notice An answer below the strike does not settle the order.
    function test_belowStrike_revertsOnTrigger() external onlyFork {
        mockAnswer(3400e8);
        settle(loadFixture("take-profit"), FLOOR, validationFailed(ASSERT_GTE_FAILED, 3400e8, 3500e8));
    }

    /// @notice One second after its expiry the order does not settle, even with
    /// an answer above the strike.
    function test_aboveStrike_revertsAfterExpiry() external onlyFork {
        mockAnswer(3600e8);
        settleAfterExpiry(loadFixture("take-profit"));
    }
}
