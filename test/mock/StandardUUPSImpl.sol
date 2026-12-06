// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {IProxyAuthorization} from "../../src/IProxyAuthorization.sol";

contract StandardUUPSImpl is UUPSUpgradeable, IProxyAuthorization {
    bool corrupt; // slot 0

    function canUpgradeFrom(address) external pure returns (bool) {
        return true;
    }
    function _authorizeUpgrade(address) internal override {}

    function isCorrupted() external view returns (bool) {
        return corrupt;
    }
}
