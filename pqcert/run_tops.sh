#!/bin/bash
# Measurements added for the TOPS version (all on one machine, M4; see results/tops_machine.txt).
#  tops_cert.jsonl      Table "Certificates": round-3 Dilithium2 (D2) and FIPS 204 ML-DSA-44 (M44), N = 2^8..2^16
#  tops_h384.jsonl      Table "384-bit commitments": M44 (and D2) with h = 256 / 384
#  tops_schemes.jsonl   Table "Signature-scheme baselines": ML-DSA-44/65/87, Dilithium2/3/5 (r3), Falcon-512 at N = 4096
#  tops_sig.jsonl       single-signature sizes and timings (sigbench)
#  tops_thresh.jsonl    proven threshold 1/3, 1/2, 2/3 x signed fraction (participation / abstention), M44, N = 4096
set -e
cargo build --release --bin bench --bin sigbench && cp target/release/bench target/release/bench256
cargo build --release --features h384 --bin bench && cp target/release/bench target/release/bench384
B=./target/release/bench256
mkdir -p results
{ echo "date: $(date -u +%FT%TZ)"; echo "uname: $(uname -srm)"; lscpu | grep -E "Model name|^CPU\(s\)|Thread|Core|Socket|MHz|L3"; echo "nproc: $(nproc)"; echo "rustc: $(rustc --version)"; } > results/tops_machine.txt
./target/release/sigbench > results/tops_sig.jsonl
OUT=results/tops_cert.jsonl; : > $OUT
for n in 256 1024 4096 16384 65536; do for s in D2 M44; do $B $s $n 0.85 lognormal 1/3 qrom 5 >> $OUT; done; done
for s in D2 M44; do $B $s 65536 0.85 lognormal 1/3 classical 5 >> $OUT; done
OUT=results/tops_schemes.jsonl; : > $OUT
for s in M44 M65 M87 D2 D3 D5 F512; do $B $s 4096 0.85 lognormal 1/3 qrom 5 >> $OUT; done
$B F512 65536 0.85 lognormal 1/3 qrom 5 >> $OUT
OUT=results/tops_h384.jsonl; : > $OUT
for n in 4096 16384 65536; do for s in M44 D2; do for h in 256 384; do
  ./target/release/bench$h $s $n 0.85 lognormal 1/3 qrom 5 | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(json.dumps({'h':$h,**d},separators=(',',':')))" >> $OUT; done; done; done
OUT=results/tops_thresh.jsonl; : > $OUT
for pf in 1/3 0.5 0.6667; do for sf in 0.95 0.85 0.75 0.6667 0.5667 0.45; do
  python3 -c "import sys; p={'1/3':1/3}.get('$pf') or float('$pf'); sys.exit(0 if $sf >= 1.12*p else 1)" || continue
  $B M44 4096 $sf lognormal $pf qrom 3 >> $OUT; done; done
echo DONE > results/tops_done
