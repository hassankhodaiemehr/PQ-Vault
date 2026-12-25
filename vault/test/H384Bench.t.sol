// SPDX-License-Identifier: MIT
// Component benchmark for a 384-bit-hash variant of PQVault (Table 3, h = 384).
// H384(x) = keccak256(0x02 || x) || first 16 bytes of keccak256(0x03 || x): two domain-separated
// Keccak calls, modelled as one 384-bit random oracle. A 384-bit digest is carried as (bytes32 hi, bytes16 lo).
// For the same data sizes as the 256-bit contract, the benchmark measures the work of respond that depends
// on the digest size (record leaf; R_sig and R_att paths of depth 16; C_cert path of depth 8), the key
// binding over the 22,400-byte expanded key, and a withdrawal climb of depth 20.
// Run in the ETHDILITHIUM main checkout (same compiler settings as the vault tests).
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";

contract HashPaths {
    struct D { bytes32 hi; bytes16 lo; }

    function _h384(bytes memory x) internal pure returns (D memory d) {
        d.hi = keccak256(abi.encodePacked(bytes1(0x02), x));
        d.lo = bytes16(keccak256(abi.encodePacked(bytes1(0x03), x)));
    }

    function climb256(bytes32 leaf, uint256 idx, bytes32[] calldata path) public pure returns (bytes32 node) {
        node = leaf;
        for (uint256 i = 0; i < path.length; i++) {
            node = (idx & 1) == 0 ? keccak256(abi.encodePacked(bytes1(0x01), node, path[i]))
                                  : keccak256(abi.encodePacked(bytes1(0x01), path[i], node));
            idx >>= 1;
        }
    }

    function climb384(D memory leaf, uint256 idx, D[] calldata path) public pure returns (D memory node) {
        node = leaf;
        for (uint256 i = 0; i < path.length; i++) {
            node = (idx & 1) == 0 ? _h384(abi.encodePacked(bytes1(0x01), node.hi, node.lo, path[i].hi, path[i].lo))
                                  : _h384(abi.encodePacked(bytes1(0x01), path[i].hi, path[i].lo, node.hi, node.lo));
            idx >>= 1;
        }
    }

    /// record leaf and the three climbs of respond, 256-bit digests
    function respondPaths256(bytes calldata sig, bytes32[] calldata sp, bytes32[] calldata ap, bytes32[] calldata cp)
        external pure returns (bytes32 r)
    {
        r = climb256(_leaf256(sig, sp, ap), 5, cp);
        r ^= climb256(keccak256(abi.encodePacked(bytes1(0x00), bytes1(0x01), sig, uint64(9))), 77, sp);
        r ^= climb256(keccak256(abi.encodePacked(bytes1(0x00), keccak256("pk"), uint64(1))), 77, ap);
    }

    function _leaf256(bytes calldata sig, bytes32[] calldata sp, bytes32[] calldata ap) internal pure returns (bytes32) {
        bytes memory paths = abi.encode(keccak256(abi.encodePacked(sp)), keccak256(abi.encodePacked(ap)));
        return keccak256(abi.encode(uint64(5), uint32(77), keccak256("pk"), uint64(1), keccak256(sig), uint64(9), paths));
    }

    /// the same with 384-bit digests everywhere
    function respondPaths384(bytes calldata sig, D[] calldata sp, D[] calldata ap, D[] calldata cp)
        external pure returns (bytes32 r)
    {
        r = climb384(_leaf384(sig, sp, ap), 5, cp).hi;
        r ^= climb384(_h384(abi.encodePacked(bytes1(0x00), bytes1(0x01), sig, uint64(9))), 77, sp).hi;
        r ^= climb384(_h384(abi.encodePacked(bytes1(0x00), keccak256("pk"), bytes16(keccak256("pk2")), uint64(1))), 77, ap).hi;
    }

    function _leaf384(bytes calldata sig, D[] calldata sp, D[] calldata ap) internal pure returns (D memory) {
        D memory hs = _h384(sig);
        bytes memory paths = abi.encode(_h384(abi.encode(sp)), _h384(abi.encode(ap)));
        return _h384(abi.encode(uint64(5), uint32(77), keccak256("pk"), bytes16(keccak256("pk2")), uint64(1), hs.hi, hs.lo, uint64(9), paths));
    }

    function keyHash256(bytes calldata blob) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), blob));
    }

    function keyHash384(bytes calldata blob) external pure returns (D memory) {
        return _h384(abi.encodePacked(bytes1(0x00), blob));
    }

    function wclimb256(bytes32[] calldata p) external pure returns (bytes32) { return climb256(keccak256("leaf"), 0x5A5A5, p); }
    function wclimb384(D[] calldata p) external pure returns (D memory) { return climb384(_h384("leaf"), 0x5A5A5, p); }
}

contract H384Bench is Test {
    HashPaths hp;
    function setUp() public { hp = new HashPaths(); }

    function _cd(bytes memory cd) internal pure returns (uint256 std) {
        uint256 z; for (uint256 i = 0; i < cd.length; i++) if (cd[i] == 0) z++;
        std = 4 * (z + 4 * (cd.length - z));
    }

    function _p256(uint256 n, uint256 s) internal pure returns (bytes32[] memory p) {
        p = new bytes32[](n); for (uint256 i = 0; i < n; i++) p[i] = keccak256(abi.encode(s, i));
    }
    function _p384(uint256 n, uint256 s) internal pure returns (HashPaths.D[] memory p) {
        p = new HashPaths.D[](n);
        for (uint256 i = 0; i < n; i++) { p[i].hi = keccak256(abi.encode(s, i)); p[i].lo = bytes16(keccak256(abi.encode(s, i, 1))); }
    }

    function testRespondPaths() public {
        bytes memory sig = new bytes(2420); for (uint256 i = 0; i < 2420; i++) sig[i] = bytes1(uint8(i * 7 + 1));
        bytes32[] memory a = _p256(16, 1); bytes32[] memory b = _p256(16, 2); bytes32[] memory c = _p256(8, 3);
        bytes memory cd = abi.encodeCall(HashPaths.respondPaths256, (sig, a, b, c));
        uint256 g = gasleft(); hp.respondPaths256(sig, a, b, c); uint256 e256 = g - gasleft();
        HashPaths.D[] memory a3 = _p384(16, 1); HashPaths.D[] memory b3 = _p384(16, 2); HashPaths.D[] memory c3 = _p384(8, 3);
        bytes memory cd3 = abi.encodeCall(HashPaths.respondPaths384, (sig, a3, b3, c3));
        g = gasleft(); hp.respondPaths384(sig, a3, b3, c3); uint256 e384 = g - gasleft();
        console.log("H384 respond paths exec 256 / 384:", e256, e384);
        console.log("H384 respond paths calldata bytes 256 / 384:", cd.length, cd3.length);
        console.log("H384 respond paths calldata gas 256 / 384:", _cd(cd), _cd(cd3));
    }

    function testKeyHash() public {
        bytes memory blob = new bytes(22400); for (uint256 i = 0; i < 22400; i++) blob[i] = bytes1(uint8(i * 13 + 5));
        uint256 g = gasleft(); hp.keyHash256(blob); uint256 a = g - gasleft();
        g = gasleft(); hp.keyHash384(blob); uint256 b = g - gasleft();
        console.log("H384 key binding exec 256 / 384 (22400-byte key):", a, b);
    }

    function testWithdrawClimb() public {
        bytes32[] memory p = _p256(20, 9); HashPaths.D[] memory p3 = _p384(20, 9);
        bytes memory cd = abi.encodeCall(HashPaths.wclimb256, (p)); bytes memory cd3 = abi.encodeCall(HashPaths.wclimb384, (p3));
        uint256 g = gasleft(); hp.wclimb256(p); uint256 a = g - gasleft();
        g = gasleft(); hp.wclimb384(p3); uint256 b = g - gasleft();
        console.log("H384 withdraw climb exec 256 / 384:", a, b);
        console.log("H384 withdraw climb calldata gas 256 / 384:", _cd(cd), _cd(cd3));
    }
}
