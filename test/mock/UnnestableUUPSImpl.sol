// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {StandardUUPSImpl} from "./StandardUUPSImpl.sol";

contract UnnestableUUPSImpl is StandardUUPSImpl {
    error Nested();

    function upgradeToAndCall(address newImplementation, bytes memory data) public payable override {
        if (bytes4(data) == this.upgradeToAndCall.selector) {
            revert Nested();
        }
        super.upgradeToAndCall(newImplementation, data);
    }
}
