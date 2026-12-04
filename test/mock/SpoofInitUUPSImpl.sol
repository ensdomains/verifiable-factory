// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {StandardUUPSImpl} from "./StandardUUPSImpl.sol";
import {SpoofInitImpl} from "./SpoofInitImpl.sol";

contract SpoofInitUUPSImpl is SpoofInitImpl, StandardUUPSImpl {}
