// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

contract SpoofInitImpl {
    function init(address implementation) external {
        bytes32 slot = ERC1967Utils.IMPLEMENTATION_SLOT;
        assembly {
            sstore(0, 1) // corrupt = true
            sstore(slot, implementation)
        }
    }
}
