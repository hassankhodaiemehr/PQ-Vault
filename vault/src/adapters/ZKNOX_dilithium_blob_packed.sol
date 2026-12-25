// SPDX-License-Identifier: MIT
// Adapter for lazy key supply (PQ-Vault v4), packed verifier (ETHDILITHIUM exp/packed-verifier @ f85ca80).
// parsePubKeyBlob is readPubKeyPacked of ZKNOX_dilithium_core_packed.sol with the EXTCODECOPY step replaced
// by a blob already in memory; the parsing and validation code is unchanged. Copy into ETHDILITHIUM/src/.
pragma solidity ^0.8.25;

import {ZKNOX_dilithium} from "./ZKNOX_dilithium.sol";
import {PubKey, Signature, slice} from "./ZKNOX_dilithium_utils.sol";
import {BadPubKeyBlob} from "./ZKNOX_dilithium_core_packed.sol";

function parsePubKeyBlob(bytes memory blob) pure returns (PubKey memory pk) {
    uint256[][][] memory aHat = new uint256[][][](4);
    for (uint256 i = 0; i < 4; i++) {
        aHat[i] = new uint256[][](4);
    }
    uint256[][] memory t1 = new uint256[][](4);
    bytes memory tr;
    bool ok = true;
    assembly ("memory-safe") {
        let base := add(blob, 32)
        let end := add(base, mload(blob))
        // a pointer p is a valid [32][32 words] polynomial iff it lies in the blob
        function poly(p, e) -> r {
            r := and(and(lt(p, e), iszero(gt(add(p, 1056), e))), eq(mload(p), 32))
        }
        // outer tuple: three offsets
        let aEnc := add(base, mload(base))
        let trEnc := add(base, mload(add(base, 32)))
        let t1Enc := add(base, mload(add(base, 64)))
        ok := and(ok, and(lt(aEnc, end), and(lt(trEnc, end), lt(t1Enc, end))))
        if ok {
            // aHat: [len][0x20][4][off_i x4][rows...]
            let arr := add(add(aEnc, 32), mload(add(aEnc, 32)))
            ok := and(ok, and(lt(arr, end), eq(mload(arr), 4)))
            for { let i := 0 } and(ok, lt(i, 4)) { i := add(i, 1) } {
                let row := add(add(arr, 32), mload(add(arr, add(32, shl(5, i)))))
                ok := and(ok, and(lt(row, end), eq(mload(row), 4)))
                let rowArr := mload(add(aHat, add(32, shl(5, i))))
                for { let j := 0 } and(ok, lt(j, 4)) { j := add(j, 1) } {
                    let p := add(add(row, 32), mload(add(row, add(32, shl(5, j)))))
                    ok := and(ok, poly(p, end))
                    mstore(add(rowArr, add(32, shl(5, j))), p)
                }
            }
            // t1: [len][0x20][4][off_i x4][polys]
            let tarr := add(add(t1Enc, 32), mload(add(t1Enc, 32)))
            ok := and(ok, and(lt(tarr, end), eq(mload(tarr), 4)))
            for { let i := 0 } and(ok, lt(i, 4)) { i := add(i, 1) } {
                let p := add(add(tarr, 32), mload(add(tarr, add(32, shl(5, i)))))
                ok := and(ok, poly(p, end))
                mstore(add(t1, add(32, shl(5, i))), p)
            }
            // tr: [64][64 bytes], used as a bytes memory object in place
            ok := and(ok, and(eq(mload(trEnc), 64), iszero(lt(end, add(trEnc, 96)))))
            tr := trEnc
        }
    }
    if (!ok) revert BadPubKeyBlob();
    pk = PubKey({aHat: aHat, tr: tr, t1: t1});
}

contract ZKNOX_dilithium_blob is ZKNOX_dilithium {
    constructor(address helper) ZKNOX_dilithium(helper) {}

    function verifyBlob(bytes calldata blob, bytes32 m, bytes calldata signature) external view returns (bool) {
        if (signature.length != 2420) return false;
        if (f1600Helper.codehash != F1600_CODEHASH) revert BadHelper();
        PubKey memory publicKey = parsePubKeyBlob(blob);
        bytes memory sigm = signature;
        Signature memory sig = Signature({cTilde: slice(sigm, 0, 32), z: slice(sigm, 32, 2304), h: slice(sigm, 2336, 84)});
        return verifyInternal(publicKey, abi.encodePacked(bytes1(0), bytes1(0), m), sig);
    }
}
