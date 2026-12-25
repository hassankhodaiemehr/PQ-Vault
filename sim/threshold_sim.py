"""Proven threshold 1/3, 1/2, 2/3 under normal participation and abstention (paper, Table "Thresholds").

For each epoch, every validator is offline independently with probability q_off, and a corrupt coalition of
stake fraction c abstains. A checkpoint can be certified iff the signed weight Ws >= (1 + delta) * Wp
(Algorithm 1). We report the share of certifiable epochs and the mean reveal count k for those epochs, and
model the open-all (postRecords) gas from the measured cost per record (Table "Gas"; two measured points,
k = 193 and k = 341, both 1.55e5 gas per record).
"""
import json, math
import numpy as np

LAMBDA, LOG2Q, KAPPA, DELTA = 128, 64, 4, 0.1
GAS_PER_RECORD = (29745600 / 193 + 52965910 / 341) / 2     # measured, EIP-7623 transaction totals
REC_PER_TX = 31                                              # 128 KB transactions

def k_rule(ratio):
    return math.ceil((LAMBDA + 2 * LOG2Q + KAPPA) / math.log2(ratio))

def run(n=4096, epochs=20000, seed=5):
    rng = np.random.default_rng(seed)
    w = np.exp(rng.normal(0, 1.5, n)); w /= w.sum()
    out = []
    for theta_name, theta in (('1/3', 1 / 3), ('1/2', 0.5), ('2/3', 2 / 3)):
        for c in (0.0, 0.1, 1 / 3 - 1e-9):
            for q_off in (0.0, 0.05, 0.1, 0.2, 0.3):
                # corrupt coalition: a fixed random set reaching stake c
                order = rng.permutation(n); acc = 0.0; corrupt = np.zeros(n, bool)
                for i in order:
                    if acc >= c - 1e-12: break
                    corrupt[i] = True; acc += w[i]
                hon = ~corrupt
                off = rng.random((epochs, n)) < q_off
                signed = ((~off) & hon) @ w                          # corrupt stake abstains
                ok = signed >= (1 + DELTA) * theta
                ks = [k_rule(s / theta) for s in signed[ok][:2000]]
                kmean = float(np.mean(ks)) if ks else None
                out.append(dict(threshold=theta_name, corrupt_abstains=round(c, 3), q_off=q_off,
                                required_signed=(1 + DELTA) * theta, signed_mean=float(signed.mean()),
                                certified_share=float(ok.mean()), k_mean=kmean,
                                post_records_gas=(kmean * GAS_PER_RECORD if kmean else None),
                                post_records_txs=(math.ceil(kmean / REC_PER_TX) if kmean else None)))
    return out

if __name__ == '__main__':
    res = run()
    json.dump(dict(gas_per_record=GAS_PER_RECORD, runs=res), open('threshold_results.json', 'w'), indent=1)
    for r in res: print(r)
