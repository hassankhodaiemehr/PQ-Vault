"""Network-level simulation of the QPoS-S sidechain with a Tendermint-style BFT finality protocol (QPoS-S/BFT).

Model (paper, Section "Consensus protocol" and "End-to-end evaluation"):
  * n validators with log-normal stake, placed in five regions; one-way latency between regions (ms) extends the
    network experiment's latencies to the aggregator (row us-east) to all pairs, with 10% log-normal jitter,
    a heavy tail (probability P_TAIL, extra exponential delay), and a global scale factor `scale`.
  * Heights are slots. In height h, round r is proposed by QPoS-S rank r+1 of slot h (ranks come from the
    exponential race of Lemma 1, sampled per slot); a proposer that is offline, silent-adversarial or suppressed
    by the DoS budget B proposes nothing. Rounds follow Tendermint: propose (timeout TP + r*TD), prevote
    (TPV + r*TD), precommit (TPC + r*TD). Votes are ML-DSA-44 signed; every vote is verified at the receiver on
    one core (0.13 ms, measured), blocks are verified with ntx signature checks on 4 cores.
  * A node prevotes the block if it received and verified it before its propose timeout, precommits it if it saw
    prevotes of more than 2/3 of the stake for it before the prevote deadline, and commits when it has
    precommits of more than 2/3 of the stake. The next height starts at max(nominal slot start, commit time of
    the 2/3-stake quantile of online honest nodes). Safety (locking) is not simulated: no node equivocates.
  * Adversarial validators (stake alpha) are either silent ("silent") or propose empty, censoring blocks and vote
    ("censor"). Honest offline validators (stake f_off) do nothing.
  * Reveals: the reveal window has L_T tail sub-windows of ELL_S slots and a common phase of ELL_0 slots; an
    honest reveal is broadcast when its (sub-)window starts and is included by the first committed block of the
    window whose proposer is honest and received it before proposing.
  * Transactions arrive at a constant rate; a block holds up to `ntx` transactions (ML-DSA-44 signed, ~2.6 KB).

Outputs per configuration: fraction of heights finalized within one nominal slot, rounds per height,
finality latency of a transaction (arrival -> commit), throughput, per-validator bandwidth and signature
verification time, and the fraction of honest reveals included in their sub-window.
"""
import json, math, sys, time
import numpy as np

REG = ['us-east', 'us-west', 'eu', 'sa', 'asia']
REG_P = np.array([0.30, 0.15, 0.30, 0.05, 0.20])
LAT = np.array([  # one-way ms
    [1, 35, 40, 60, 95],
    [35, 1, 70, 90, 60],
    [40, 70, 1, 95, 110],
    [60, 90, 95, 1, 160],
    [95, 60, 110, 160, 1]], dtype=float) / 1e3
P_TAIL, TAIL_MEAN = 0.01, 0.2
T_VOTE = 0.13e-3            # ML-DSA-44 verification, one core (measured, Section 9)
VOTE_BYTES = 2420 + 120     # signature + height/round/block hash/validator index
TX_BYTES = 2420 + 180       # ML-DSA-44 signed transfer
UPLINK = 50e6               # bit/s per validator

def stakes(n, rng):
    s = np.exp(rng.normal(0, 1.5, n)); return s / s.sum()

def pick(order, w, target):
    out, acc = [], 0.0
    for i in order:
        if acc >= target - 1e-12: break
        out.append(i); acc += w[i]
    return out

def quorum_time(arr, w, mask, need):
    """arr[i, k]: arrival time at node k of the vote of node i (inf if none). Votes are verified in arrival order
    at T_VOTE each. Returns, per node k, the time at which verified votes of `mask` voters exceed `need` stake."""
    n = arr.shape[0]
    a = np.where(mask[:, None], arr, np.inf)
    idx = np.argsort(a, axis=0)
    sa = np.take_along_axis(a, idx, axis=0)
    ws = np.where(np.isfinite(sa), w[idx], 0.0)
    m = np.arange(n)[:, None]
    # completion time of the m-th verification: T*(m+1) + max_{l<=m}(a_l - l*T)
    fin = np.where(np.isfinite(sa), sa, np.nan)
    tmp = np.where(np.isfinite(sa), sa - m * T_VOTE, -np.inf)
    done = T_VOTE * (m + 1) + np.maximum.accumulate(tmp, axis=0)
    cum = np.cumsum(ws, axis=0)
    ok = cum > need
    first = np.where(ok.any(axis=0), ok.argmax(axis=0), -1)
    out = np.full(n, np.inf)
    sel = first >= 0
    out[sel] = done[first[sel], np.arange(n)[sel]]
    return out

def run(n=100, alpha=0.0, adv='silent', f_off=0.0, B=0, scale=1.0, slot=4.0, ntx=385, heights=2000,
        TP=1.5, TPV=0.5, TPC=0.5, TD=0.5, L_T=25, ELL_S=52, ELL_0=52, seed=1):
    rng = np.random.default_rng(seed)
    w = stakes(n, rng)
    reg = rng.choice(5, n, p=REG_P)
    order = rng.permutation(n)
    advset = pick(order, w, alpha) if alpha > 0 else []
    rest = [i for i in order if i not in set(advset)]
    offset = pick(rest, w, f_off) if f_off > 0 else []
    is_adv = np.zeros(n, bool); is_adv[advset] = True
    is_off = np.zeros(n, bool); is_off[offset] = True
    honest_on = ~is_adv & ~is_off
    voters = honest_on | (is_adv & (adv == 'censor'))
    need = 2.0 / 3.0
    blk_bytes = ntx * TX_BYTES
    t_blk_verify = ntx * T_VOTE / 4
    base = LAT[reg][:, reg]
    t = 0.0
    commit_t = np.zeros(heights); start_t = np.zeros(heights); rounds_used = np.zeros(heights, int)
    proposer = np.full(heights, -1); prop_time = np.zeros(heights)
    honest_block = np.zeros(heights, bool)
    votes_rx = 0; votes_verified_per_node = 0.0
    for h in range(heights):
        nominal = h * slot
        t = max(t, nominal); start_t[h] = t
        ranks = np.argsort(rng.exponential(1.0, n) / w)          # QPoS-S ranking of slot h (Lemma 1)
        # DoS: the adversary suppresses the B best-ranked honest identities of the slot
        supp = set([i for i in ranks if not is_adv[i]][:B])
        r = 0; tr = t
        while True:
            p = ranks[r % n]
            to_prop = TP + r * TD; to_pv = TPV + r * TD; to_pc = TPC + r * TD
            proposes = (not is_off[p]) and (p not in supp) and (honest_on[p] or adv == 'censor')
            jit = lambda: base * scale * np.exp(rng.normal(0, 0.1, (n, n))) + \
                np.where(rng.random((n, n)) < P_TAIL, rng.exponential(TAIL_MEAN * scale, (n, n)), 0.0)
            if proposes:
                d = jit()[p] + 2 * blk_bytes * 8 / UPLINK           # two gossip hops for the block body
                d[p] = 0.0
                recv = tr + d + t_blk_verify
                pv_block = voters & (recv <= tr + to_prop)
                pv_time = np.where(pv_block, recv, tr + to_prop)
            else:
                pv_block = np.zeros(n, bool); pv_time = np.full(n, tr + to_prop)
            D = jit()
            arr_pv = pv_time[:, None] + D
            q_pv = quorum_time(arr_pv, w, pv_block & voters, need)
            pc_block = voters & (q_pv <= tr + to_prop + to_pv)
            pc_time = np.where(pc_block, q_pv, tr + to_prop + to_pv)
            D2 = jit()
            arr_pc = pc_time[:, None] + D2
            q_pc = quorum_time(arr_pc, w, pc_block & voters, need)
            votes_rx += 2 * voters.sum()
            if np.isfinite(q_pc[honest_on]).any() and w[honest_on & np.isfinite(q_pc)].sum() > 0:
                # commit time of the height: 2/3-stake quantile over online honest nodes (finite entries)
                ho = np.where(honest_on)[0]
                ct = q_pc[ho]; ww = w[ho]
                o = np.argsort(ct); cw = np.cumsum(ww[o]) / ww.sum()
                k = np.searchsorted(cw, 2 / 3)
                tc = ct[o][min(k, len(o) - 1)]
                if np.isfinite(tc):
                    commit_t[h] = tc; rounds_used[h] = r + 1; proposer[h] = p; prop_time[h] = tr
                    honest_block[h] = bool(honest_on[p])
                    t = tc
                    break
            tr = tr + to_prop + to_pv + to_pc
            r += 1
            if r > 50: raise RuntimeError('no progress')
    # ---- metrics
    dur = commit_t - start_t
    in_slot = float(np.mean(dur <= slot))                      # height finalized within one slot of its start
    lag_end = float(commit_t[-1] - heights * slot)              # schedule lag at the end of the run (s)
    total_time = commit_t[-1]
    # transactions: constant arrival at the saturated rate; tx arriving at time x is included in the first
    # block proposed (by an honest proposer) after x + 0.1 s (gossip) and is final at that block's commit
    tx_arr = np.sort(rng.uniform(0, total_time * 0.95, 20000))
    hp = np.where(honest_block)[0]
    j = np.searchsorted(prop_time[hp], tx_arr + 0.1)
    okj = j < len(hp)
    lat = commit_t[hp[j[okj]]] - tx_arr[okj]
    thr = honest_block.sum() * ntx / total_time
    # reveals: sub-windows of ELL_S heights (tail) and ELL_0 (common phase), consecutive within the run
    win = [ELL_0] + [ELL_S] * L_T
    starts = np.cumsum([0] + win[:-1]); incl = []
    reps = max(1, heights // sum(win))
    for rep in range(reps):
        off = rep * sum(win)
        for s0, l in zip(starts, win):
            a, b = off + s0, off + s0 + l
            if b > heights: break
            # reveal sent at start_t[a]; needs an honest committed block in (a, b) proposed after start_t[a]+0.25 s
            ok = np.any(honest_block[a + 1:b] & (prop_time[a + 1:b] >= start_t[a] + 0.25))
            incl.append(ok)
    # bytes received per validator: every proposal body once, every vote of every round (all-to-all)
    down = (honest_block.sum() * blk_bytes + rounds_used.sum() * 2 * voters.sum() * VOTE_BYTES) * 8 / total_time / 1e6
    return dict(n=n, alpha=alpha, adv=adv, f_off=f_off, B=B, scale=scale, slot=slot, ntx=ntx, heights=heights,
                p_single_slot=in_slot, lag_end_s=lag_end, rounds_mean=float(rounds_used.mean()), rounds_p99=int(np.percentile(rounds_used, 99)),
                height_s_median=float(np.median(dur)), height_s_p99=float(np.percentile(dur, 99)),
                finality_s_median=float(np.median(lat)), finality_s_p99=float(np.percentile(lat, 99)),
                throughput_tps=float(thr), honest_blocks=float(honest_block.mean()),
                reveal_windows=len(incl), reveal_included=float(np.mean(incl)) if incl else None,
                per_node_down_mbps=float(down), votes_verified_per_height=float(2 * voters.sum() * rounds_used.mean()),
                vote_verify_ms_per_height=float(2 * voters.sum() * rounds_used.mean() * T_VOTE * 1e3))

def withdrawal_latency(T_ch=7 * 86400, intervals=(3600, 8000, 6 * 3600, 86400), finality=5.0, cert=0.7, l1=24.0, rng=None, m=200000):
    """User wait from a sidechain withdrawal transaction until the vault pays it, without disputes.
    Chained proposals: the next checkpoint is cut after U(0, I); sequential (one pending proposal): after
    U(0, T_ch + l1) since a proposal must wait for its predecessor's finalization."""
    rng = rng or np.random.default_rng(7)
    out = []
    for I in intervals:
        wtime = finality + rng.uniform(0, I, m) + cert + l1 + T_ch + 2 * l1
        out.append(dict(design='chained', interval_h=I / 3600, median_d=float(np.median(wtime) / 86400),
                        p99_d=float(np.percentile(wtime, 99) / 86400), max_d=float((finality + I + cert + 3 * l1 + T_ch) / 86400)))
    wtime = finality + rng.uniform(0, T_ch + l1, m) + cert + l1 + T_ch + 2 * l1
    out.append(dict(design='sequential', interval_h=(T_ch + l1) / 3600, median_d=float(np.median(wtime) / 86400),
                    p99_d=float(np.percentile(wtime, 99) / 86400), max_d=float((finality + T_ch + cert + 4 * l1 + T_ch) / 86400)))
    return out

if __name__ == '__main__':
    quick = len(sys.argv) > 1 and sys.argv[1] == 'quick'
    H = 300 if quick else 2000
    res = []
    t0 = time.time()
    grid = []
    for scale in (1, 2, 4, 8):
        for f_off in (0.0, 0.1, 0.2):
            grid.append(dict(scale=scale, f_off=f_off))
    for g in grid:
        res.append(run(heights=H, **g))
    for adv in ('silent', 'censor'):
        for B in (0, 1):
            res.append(run(heights=H, alpha=0.2, adv=adv, f_off=0.1, B=B))
    res.append(run(heights=H, alpha=0.3, adv='censor', f_off=0.0, B=1))
    for n in (200, 400):
        res.append(run(n=n, heights=H // 2))
        res.append(run(n=n, heights=H // 2, f_off=0.1, scale=4))
    for ntx in (770,):
        res.append(run(heights=H, ntx=ntx))
        res.append(run(heights=H, ntx=ntx, scale=4))
    out = dict(runs=res, withdrawal=withdrawal_latency(), withdrawal_tch_1d=withdrawal_latency(T_ch=86400, intervals=(8000,)), seconds=time.time() - t0)
    json.dump(out, open('bft_results.json' if not quick else 'bft_results_quick.json', 'w'), indent=1)
    for r in res:
        print({k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()})
    for x in out['withdrawal']: print(x)
