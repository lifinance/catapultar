// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.30;

import { TriggerOrderHarness } from "./TriggerOrderHarness.sol";

/**
 * @title DerivedLteTest
 * @notice The golden Stop Loss program on a Base fork: the order settles when the
 * ETH/USD answer is at most the stop of 2000 USD.
 */
contract DerivedLteTest is TriggerOrderHarness {
    /// @notice An answer below the stop settles the order.
    function test_belowStop_settles() external onlyFork {
        mockAnswer(1990e8);
        settle(loadFixture("stop-loss"), FLOOR, "");
    }

    /// @notice An answer above the stop does not settle the order.
    function test_aboveStop_revertsOnTrigger() external onlyFork {
        mockAnswer(2010e8);
        settle(loadFixture("stop-loss"), FLOOR, validationFailed(ASSERT_LTE_FAILED, 2010e8, 2000e8));
    }

    /// @notice One second after its expiry the order does not settle, even with
    /// an answer below the stop.
    function test_belowStop_revertsAfterExpiry() external onlyFork {
        mockAnswer(1990e8);
        settleAfterExpiry(loadFixture("stop-loss"));
    }
}
