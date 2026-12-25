# Changelog

## 2.0.0 (December 2026): artifact of the TOPS version (tag `v2.0.0`)

### Vault (`vault/`)
- Open-all request now requires a bond `BOND_O`: paid to the relayer at finalization (covers the posting), refunded on any rejection (`refundAll`), paid with `BOND_R` on `timeoutAll`.
- Lazy key supply: `respondLazy` takes the expanded ML-DSA key as calldata and checks `keccak256(0x00 || key) == pkHash`; no per-validator key registration on L1. A fixed amount of gas (`verifyGas`, constructor) is forwarded to the verifier, and a caller that supplies less reverts. Adapters `src/adapters/ZKNOX_dilithium_blob_{nist,packed}.sol`.
- Chained proposals: `proposeAfter(parent, ...)` proposes epoch `e+1` on top of a pending proposal; finalization in order; stale if the parent loses.
- Tests: 27 per verifier at k = 193 (lazy keys, gas starvation, bonded open-all, chained proposals, 10-checkpoint pipelines with and without open-all); 4 per verifier at k = 341 (open-all posting with one lazy dispute, 10-checkpoint pipelines with and without open-all, and the latest-eligibility case: late open-all, posting at its deadline, coin challenge answered at its deadline, finalization after 11 days); and `H384Bench.t.sol` (384-bit digest components). Results: `results/vault_{nist,packed}_v4.txt`, `results/vault_k340_{nist,packed}_v4.txt`, `results/h384_components.txt`. `gen_vectors.py` takes a signed fraction and an output name. The bond constants (`BOND_R = BOND_O = 1 ether`, `BOND_C = 0.1 ether`) are test values; a deployment must set `BOND_R >= BOND_O + BOND_C` (see the paper, Sec. 9.2).

### Certificates (`pqcert/`)
- ML-DSA-65 and ML-DSA-87 backends; `sigbench` covers all schemes.
- `run_tops.sh` writes one JSON object per line; `results/tops_h384.jsonl` was rewritten in that format (the digest width `h` is now a field of each object instead of a separate object on the same line).
- `run_tops.sh`: FIPS 204 versions of the certificate, 384-bit and baseline tables, and thresholds 1/3, 1/2, 2/3 under abstention (`results/tops_*.jsonl`, machine in `results/tops_machine.txt`).

### Simulations (`sim/`, `analysis/`)
- `bft_sim.py`: QPoS-S with Tendermint-style BFT under WAN delay, offline, silent or censoring validators and DoS; withdrawal latency. `threshold_sim.py`: certifiable share under abstention. `analysis/fig_bft.py`: figure.


## 1.0.0 (October 2026): artifact of the TDSC submission

### Certificates (`pqcert`, `net/pycert.py`)

- The verifier follows Alg. 1 of the paper exactly:
  - QROM reveal rule `k_rev = ceil((lambda + 2 log2 q + 4) / log2(Ws/Wp))`;
  - `(1+delta) Wp <= Ws <= W`, with `W` and `N` taken from the verifier's state;
  - `1 <= |P| <= k_rev` and positions in `[N]`;
  - every coin is covered and every reveal covers a coin;
  - positive weights, intervals inside `[0, Ws)`;
  - ML-DSA checks and both multiproofs.
- Three omissions of the earlier prototype (our 2025 post-quantum sidechain prototype) are fixed. Each one alone made certificates forgeable:
  - coin coverage was not checked;
  - intervals were accumulated over all attestors and not checked;
  - a heuristic `k_rev` was used.
- New backend: FIPS 204 ML-DSA-44 (`ml-dsa` =0.1.1), next to the round-3 Dilithium backend of the prototype. Round-3 schemes are now labelled `Dilithium{2,3,5}-r3`.
- `bench` accepts the proven fraction `1/3` (integer `floor(W/3)`) and adds the negative test `neg_extra_unused_reveal`.
- `run_h384.sh` reproduces the Keccak-384 comparison.
- `net/`: the light clients pass the verifier state (`W`, `N`) to `pycert.verify`.

### Vault (`vault/PQVault.sol`)

- Dispute state machine:
  - strict challenge deadline, inclusive response and posting deadlines;
  - finalization waits for every open dispute;
  - bond-free open-all, once per proposal;
  - stale proposals;
  - re-proposal after a rejection.
- The vault recomputes the signed checkpoint message `M_e` from the header. This binds the chain id, the vault address, the epoch, the parent, `omega_e`, the next attestor root, `W` and `N`.
- Withdrawals are leaves of `omega_e` with a global nullifier. Bonds and rewards are pull payments.
- 17 Foundry tests per verifier. `setup_and_test.sh` reproduces all gas numbers exactly (forge 1.5.1, solc 0.8.30, ZKNOX `f9f4fe1` and `f85ca80`).

### Leader election (`sim/`)

- `reveal_order_sim.py` (new) checks, at model level:
  - the random reveal order (`P[c >= x] <= alpha^x` under Sybil splitting);
  - consecutive steered epochs (`E[2^c] <= mu`) and target-slot capture;
  - the probability that a slot is not guaranteed under denial of service.

### Reproducibility

- All scripts use paths relative to the repository; the absolute paths of the development machine are gone.
- `analysis/figs.py` regenerates the figures from the stored results.
