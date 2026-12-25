// SPDX-License-Identifier: MIT
// Adapter for lazy key supply (PQ-Vault v4): verifies an ML-DSA-44 signature against an expanded public key
// given as a byte blob (calldata) instead of an SSTORE2 pointer. Same encoding and same verifyInternal as
// ZKNOX_dilithium (NIST verifier, ETHDILITHIUM main @ f9f4fe1). Copy into ETHDILITHIUM/src/ to build.
pragma solidity ^0.8.25;

import {ZKNOX_dilithium} from "./ZKNOX_dilithium.sol";
import {PubKey, Signature, slice} from "./ZKNOX_dilithium_utils.sol";

contract ZKNOX_dilithium_blob is ZKNOX_dilithium {
    /// @param blob abi.encode(abi.encode(aHat), tr, abi.encode(t1)), i.e. the SSTORE2 payload without the 0x00 prefix
    function verifyBlob(bytes calldata blob, bytes32 m, bytes calldata signature) external pure returns (bool) {
        if (signature.length != 2420) return false;
        (bytes memory aHatEncoded, bytes memory tr, bytes memory t1Encoded) = abi.decode(blob, (bytes, bytes, bytes));
        uint256[][][] memory aHat = abi.decode(aHatEncoded, (uint256[][][]));
        uint256[][] memory t1 = abi.decode(t1Encoded, (uint256[][]));
        bytes memory sigm = signature;
        Signature memory sig = Signature({cTilde: slice(sigm, 0, 32), z: slice(sigm, 32, 2304), h: slice(sigm, 2336, 84)});
        return verifyInternal(PubKey({aHat: aHat, tr: tr, t1: t1}), abi.encodePacked(bytes1(0), bytes1(0), m), sig);
    }
}
