"""Figure: QPoS-S/BFT network simulation (sim/bft_results.json) -> figs/fig_bft.pdf"""
import json, os, sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
src = os.path.join(HERE, '..', 'sim', 'bft_results.json')
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'fig_bft.pdf')
runs = [r for r in json.load(open(src))['runs'] if r['n'] == 100 and r['alpha'] == 0 and r['ntx'] == 385]
COL = {0.0: '#2a78d6', 0.1: '#eb6834', 0.2: '#1baf7a'}   # same palette as figs.py
MK = {0.0: 'o', 0.1: 's', 0.2: '^'}
# same boxed style as the other figures (analysis/figs.py)
plt.rcParams.update({'font.size': 8, 'font.family': 'serif', 'axes.linewidth': 0.8, 'axes.edgecolor': 'black',
                     'axes.grid': True, 'grid.color': '#e3e3e3', 'grid.linewidth': 0.5, 'axes.axisbelow': True,
                     'lines.linewidth': 1.4, 'lines.markersize': 4, 'legend.frameon': True, 'legend.edgecolor': '#555555',
                     'legend.fancybox': False, 'legend.framealpha': 1.0, 'legend.fontsize': 6.5, 'legend.borderpad': 0.4,
                     'xtick.direction': 'in', 'ytick.direction': 'in', 'xtick.top': True, 'ytick.right': True,
                     'axes.spines.top': True, 'axes.spines.right': True, 'savefig.bbox': 'tight', 'savefig.pad_inches': 0.03})
fig, ax = plt.subplots(1, 2, figsize=(6.6, 2.3))
scales = [1, 2, 4, 8]
for f in (0.0, 0.1, 0.2):
    rs = sorted([r for r in runs if r['f_off'] == f], key=lambda r: r['scale'])
    x = [r['scale'] for r in rs]
    lab = f'{int(f*100)}% offline'
    ax[0].plot(x, [r['p_single_slot'] for r in rs], color=COL[f], marker=MK[f], ms=4, label=lab)
    ax[1].plot(x, [r['finality_s_median'] for r in rs], color=COL[f], marker=MK[f], ms=4, label=lab + ' (median)')
    ax[1].plot(x, [r['finality_s_p99'] for r in rs], color=COL[f], marker=MK[f], ms=4, ls='--', mfc='white')
for a in ax:
    a.set_xscale('log', base=2); a.set_xticks(scales); a.set_xticklabels([f'{s}x' for s in scales])
    a.set_xlabel('network delay scale'); a.minorticks_off()
ax[0].set_ylabel('heights final within one slot'); ax[0].set_ylim(0.5, 1.02)
ax[1].set_ylabel('transaction finality (s)'); ax[1].set_ylim(0, 19)
ax[0].legend(loc='lower left')
ax[1].text(1, 18.6, 'dashed: 99th percentile', ha='left', va='top', color='#444444', fontsize=6.5)
ax[0].set_title('(a) single-slot finality', fontsize=8); ax[1].set_title('(b) finality latency, solid: median', fontsize=8)
fig.tight_layout(); fig.savefig(out); print(out)
