// SPDX-License-Identifier: MIT
// Open-all posting and one dispute for the abstention configuration: the corrupt third abstains and 85% of the
// honest stake signs (Ws/Wp = 1.70, k = 341). Vectors: gen_vectors.py 1024 0.5655 vectors340.
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {SSTORE2} from "sstore2/SSTORE2.sol";
import {ZKNOX_dilithium_blob} from "../src/ZKNOX_dilithium_blob.sol";
import {PQVault, IMLDSA} from "../src/PQVault.sol";
import {F1600Helper} from "./F1600Helper.sol";

contract PQVaultK340PackedTest is Test {
    struct V {
        uint64 W; uint64 Wp; uint64 N; bytes32 M; bytes32 rAtt; bytes32 rSig; uint64 Ws; uint64 k; bytes32 cCert;
        uint32[] distinct; bytes[] pkdata; PQVault.Record[] records; bytes32 omega; address recipient; uint256 amount; uint64 nonce;
        uint256 windex; bytes32[] wpath; address vaultAddr; uint256 chainId;
        bytes32 hBlock; bytes32 stateRoot; bytes32 rAttNext; bytes32 bindRoot; uint64 Wnext; uint64 Nnext;
    }

    ZKNOX_dilithium_blob mldsa;
    PQVault vault;
    V v;
    mapping(uint32 => bytes) pkBlob;
    address constant THIRD = address(0xBEEF);

    function _txTotal(bytes memory cd, uint256 exec) internal pure returns (uint256) {
        uint256 z; for (uint256 i = 0; i < cd.length; i++) if (cd[i] == 0) z++;
        uint256 tokens = z + 4 * (cd.length - z);
        uint256 std = 4 * tokens; uint256 fl = 10 * tokens;
        return 21000 + (std + exec > fl ? std + exec : fl);
    }

    function setUp() public {
        V memory d = abi.decode(vm.readFileBinary("vault/vectors340.bin"), (V));
        v.W = d.W; v.Wp = d.Wp; v.N = d.N; v.M = d.M; v.rAtt = d.rAtt; v.rSig = d.rSig; v.Ws = d.Ws; v.k = d.k; v.cCert = d.cCert;
        v.omega = d.omega; v.hBlock = d.hBlock; v.stateRoot = d.stateRoot; v.rAttNext = d.rAttNext; v.bindRoot = d.bindRoot;
        v.Wnext = d.Wnext; v.Nnext = d.Nnext;
        for (uint256 i = 0; i < d.records.length; i++) v.records.push(d.records[i]);
        for (uint256 i = 0; i < d.distinct.length; i++) pkBlob[d.distinct[i]] = d.pkdata[i];
        mldsa = new ZKNOX_dilithium_blob(F1600Helper.deploy(vm));
        vm.chainId(d.chainId);
        deployCodeTo("PQVault.sol:PQVault", abi.encode(IMLDSA(address(mldsa)), d.rAtt, d.W, d.N, uint256(3_000_000)), d.vaultAddr);
        vault = PQVault(d.vaultAddr);
        vm.deal(address(this), 100 ether); vm.deal(THIRD, 10 ether);
    }

    function testOpenAllK340() public {
        PQVault.Header memory h = PQVault.Header(1, v.hBlock, v.stateRoot, v.omega, v.rAttNext, v.bindRoot, v.Wnext, v.Nnext);
        uint256 id = vault.propose{value: 1 ether}(h, v.rSig, v.Ws, v.k, v.cCert);
        vm.prank(THIRD); vault.challengeAll{value: 1 ether}(id);
        uint256 k = v.records.length; uint256 i0 = 0; uint256 nTx = 0; uint256 totBytes = 0; uint256 totGas = 0; uint256 totExec = 0;
        while (i0 < k) {
            uint256 sz = 100; uint256 i1 = i0;
            while (i1 < k) { uint256 s = abi.encode(v.records[i1]).length; if (sz + s > 128 * 1024) break; sz += s; i1++; }
            PQVault.Record[] memory batch = new PQVault.Record[](i1 - i0);
            for (uint256 t = i0; t < i1; t++) batch[t - i0] = v.records[t];
            bytes memory cd = abi.encodeCall(PQVault.postRecords, (id, batch));
            vault.postRecords(id, batch);
            uint256 used = vm.lastCallGas().gasTotalUsed;
            nTx++; totBytes += cd.length; totGas += _txTotal(cd, used); totExec += used; i0 = i1;
        }
        console.log("OPENALL340 k / txs / total calldata bytes:", k, nTx, totBytes);
        console.log("OPENALL340 total exec gas / total tx gas (EIP-7623):", totExec, totGas);
        (,, bool allPending) = vault.openCount(id); assertFalse(allPending);
        // one dispute on this certificate, lazy key supply
        vault.challenge{value: 0.1 ether}(id, 17);
        PQVault.Record memory r = v.records[17];
        bytes memory cdr = abi.encodeCall(PQVault.respondLazy, (id, r, pkBlob[r.pos]));
        vault.respondLazy(id, r, pkBlob[r.pos]);
        console.log("GAS340 respondLazy tx total:", _txTotal(cdr, vm.lastCallGas().gasTotalUsed));
        (,, uint8 st) = vault.chals(id, 17); assertEq(st, 2);
    }

    function _hdr(uint64 e) internal view returns (PQVault.Header memory) {
        return PQVault.Header(e, v.hBlock, v.stateRoot, v.omega, v.rAttNext, v.bindRoot, v.Wnext, v.Nnext);
    }

    function _postAllQuiet(uint256 id) internal returns (uint256 tot) {
        uint256 k = v.records.length; uint256 i0 = 0;
        while (i0 < k) {
            uint256 sz = 100; uint256 i1 = i0;
            while (i1 < k) { uint256 s = abi.encode(v.records[i1]).length; if (sz + s > 128 * 1024) break; sz += s; i1++; }
            PQVault.Record[] memory batch = new PQVault.Record[](i1 - i0);
            for (uint256 t = i0; t < i1; t++) batch[t - i0] = v.records[t];
            bytes memory cd = abi.encodeCall(PQVault.postRecords, (id, batch));
            vault.postRecords(id, batch);
            tot += _txTotal(cd, vm.lastCallGas().gasTotalUsed); i0 = i1;
        }
    }

    // ten chained checkpoints at k = 341, one per day, with or without an open-all request on every checkpoint
    function _pipeline340(uint256 n, bool openAll) internal returns (uint256 relayerGas, uint256 lastFinalAt) {
        uint256 t0 = vm.getBlockTimestamp();
        uint256[] memory ids = new uint256[](n);
        uint256 nf = 0;
        for (uint256 d = 0; nf < n; d++) {
            vm.warp(t0 + d * 1 days);
            if (d < n) {
                uint64 e = uint64(d + 1);
                PQVault.Header memory h = _hdr(e);
                bytes memory cd; uint256 g;
                if (e == 1) {
                    cd = abi.encodeCall(PQVault.propose, (h, v.rSig, v.Ws, v.k, v.cCert));
                    g = gasleft(); ids[0] = vault.propose{value: 1 ether}(h, v.rSig, v.Ws, v.k, v.cCert);
                } else {
                    cd = abi.encodeCall(PQVault.proposeAfter, (ids[e - 2], h, v.rSig, v.Ws, v.k, v.cCert));
                    g = gasleft(); ids[e - 1] = vault.proposeAfter{value: 1 ether}(ids[e - 2], h, v.rSig, v.Ws, v.k, v.cCert);
                }
                relayerGas += _txTotal(cd, g - gasleft());
                if (openAll) {
                    vm.prank(THIRD); vault.challengeAll{value: 1 ether}(ids[e - 1]);
                    relayerGas += _postAllQuiet(ids[e - 1]);
                }
            }
            while (nf < n && ids[nf] != 0 && vm.getBlockTimestamp() >= vault.challengeDeadline(ids[nf])) {
                uint256 g = gasleft(); vault.finalize(ids[nf]);
                relayerGas += _txTotal(abi.encodeCall(PQVault.finalize, (ids[nf])), g - gasleft());
                assertEq(vault.status(ids[nf]), 2);
                console.log("PIPE340 epoch / proposed at (h) / finalized at (h):", nf + 1, (nf * 1 days) / 1 hours, (vm.getBlockTimestamp() - t0) / 1 hours);
                nf++;
            }
        }
        lastFinalAt = vm.getBlockTimestamp() - t0;
    }

    function testPipeline340NoDisputes() public {
        (uint256 rg, uint256 tf) = _pipeline340(10, false);
        console.log("PIPE340 no open-all: checkpoints / relayer tx gas / last finalized at (h):", 10, rg, tf / 1 hours);
    }

    function testPipeline340OpenAllEvery() public {
        (uint256 rg, uint256 tf) = _pipeline340(10, true);
        console.log("PIPE340 open-all on every checkpoint: checkpoints / relayer tx gas / last finalized at (h):", 10, rg, tf / 1 hours);
        assertEq(vault.owed(THIRD), 0);
    }

    // worst-case timing: an open-all request just before the challenge deadline, posting at its deadline,
    // then a coin challenge just before the extended deadline, answered at its deadline
    function testLatestEligibility() public {
        uint256 t0 = vm.getBlockTimestamp();
        uint256 id = vault.propose{value: 1 ether}(_hdr(1), v.rSig, v.Ws, v.k, v.cCert);
        vm.warp(t0 + 7 days - 1);
        vm.prank(THIRD); vault.challengeAll{value: 1 ether}(id);
        vm.warp(t0 + 8 days - 1);
        _postAllQuiet(id);
        uint256 dl = vault.challengeDeadline(id);
        console.log("TIMING challenge deadline after late open-all (s since proposal):", dl - t0);
        vm.warp(dl - 1);
        vault.challenge{value: 0.1 ether}(id, 17);
        vm.warp(dl);
        vm.expectRevert(); vault.finalize(id);          // deadline reached, but a coin challenge is open
        vm.warp(dl - 1 + 1 days);                       // the relayer answers at the response deadline
        PQVault.Record memory r = v.records[17];
        vault.respondLazy(id, r, pkBlob[r.pos]);
        vault.finalize(id);
        assertEq(vault.status(id), 2);
        console.log("TIMING finalized at (s since proposal):", vm.getBlockTimestamp() - t0);
    }
}
