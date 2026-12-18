// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
contract ModexpProbe {
    constructor() {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0x20) mstore(add(ptr, 0x20), 0x20) mstore(add(ptr, 0x40), 0x20)
            mstore(add(ptr, 0x60), 3)
            mstore(add(ptr, 0x80), 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeb)
            mstore(add(ptr, 0xa0), 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed)
            let g0 := gas()
            pop(staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20))
            let g1 := gas()
            pop(staticcall(gas(), 0x02, ptr, 0x41, ptr, 0x20))
            let g2 := gas()
            mstore(0, sub(g0, g1))
            mstore(0x20, sub(g1, g2))
            return(0, 0x40)
        }
    }
}
