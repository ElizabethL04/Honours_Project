"""Compare direct distribution and Akl–Taylor on identical graph policies."""
import argparse, csv, sys, platform
from pathlib import Path
from time import perf_counter_ns
from statistics import median
from random import Random
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'complex_graphs'))
from test_scalability import make_graph, FAMILIES
from policy import build_policy
from akl_taylor import Authority, derive
from encryption import cipher as akl_cipher
from direct_distribution import DirectAuthority, retrieve, cipher as direct_cipher
from cryptography.fernet import InvalidToken
import networkx as nx
import cryptography

def width(x):
    return max(1, (x.bit_length()+7)//8)

def timed(fn):
    start = perf_counter_ns(); value = fn(); return value, (perf_counter_ns()-start)/1000

def evaluate(g, family, seed, trial, samples):
    classes, labels = build_policy(list(g), list(g.edges))
    pairs = [(s,r) for s in g for r in nx.descendants(g,s)|{s}]
    allowed = set(pairs)
    chosen = Random(seed+trial).sample(pairs, min(samples,len(pairs)))
    rows = []
    for scheme in ('direct','akl_taylor') if trial%2 else ('akl_taylor','direct'):
        def setup():
            a = DirectAuthority(labels) if scheme=='direct' else Authority(labels)
            return a, {c:a.issue(c) for c in labels}
        (a, creds), setup_us = timed(setup)
        if scheme=='direct':
            get = lambda r,s: retrieve(creds[r],s)
            cipher = direct_cipher
            assignments = sum(map(len,creds.values()))
            private = assignments*32; public = 0
        else:
            get = lambda r,s: derive(creds[r],s,a.public)
            cipher = lambda k: akl_cipher(k,a.public.modulus)
            assignments = len(creds)
            private = assignments*width(a.public.modulus)
            public = width(a.public.modulus)+sum(map(width,a.public.exponents.values()))
        msg = b'comparative evaluation message'
        tokens = {s:cipher(get(s,s)).encrypt(msg) for s in labels}
        mismatches = 0
        for s in g:
            for r in g:
                sc, rc = classes[s], classes[r]
                try:
                    key = get(rc,sc)
                    success = cipher(key).decrypt(tokens[sc]) == msg
                except (KeyError, ValueError, InvalidToken):
                    success = False
                mismatches += success != ((s,r) in allowed)
        retrieval, enc, dec = [], [], []
        for s,r in chosen:
            sc,rc = classes[s],classes[r]
            key,t = timed(lambda:get(rc,sc)); retrieval.append(t)
            token,t = timed(lambda:cipher(get(sc,sc)).encrypt(msg)); enc.append(t)
            plain,t = timed(lambda:cipher(get(rc,sc)).decrypt(token)); dec.append(t)
            assert plain == msg
        rows.append(dict(family=family,entities=len(g),edges=g.number_of_edges(),security_classes=len(labels),seed=seed,trial=trial,scheme=scheme,authorized_pairs=len(pairs),total_pairs=len(g)**2,mismatches=mismatches,correctness_pct=100*(1-mismatches/len(g)**2),private_assignments=assignments,private_bytes=private,public_bytes=public,total_bytes=private+public,setup_us=setup_us,retrieval_us=median(retrieval),encrypt_us=median(enc),decrypt_us=median(dec),timed_pairs=len(chosen)))
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--sizes',nargs='+',type=int,default=[10,25,50,100]); p.add_argument('--families',nargs='+',choices=FAMILIES,default=FAMILIES); p.add_argument('--trials',type=int,default=3); p.add_argument('--samples',type=int,default=100); p.add_argument('--seed',type=int,default=4106); p.add_argument('--output',type=Path,default=Path(__file__).with_name('comparison_results.csv')); args=p.parse_args()
    if min(*args.sizes,args.trials,args.samples)<1: p.error('positive sizes, trials and samples required')
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('w',newline='') as f:
        writer=None; errors=0
        for family in args.families:
            for n in args.sizes:
                for trial in range(1,args.trials+1):
                    rows=evaluate(make_graph(family,n,args.seed),family,args.seed,trial,args.samples)
                    if writer is None: writer=csv.DictWriter(f,fieldnames=list(rows[0])); writer.writeheader()
                    writer.writerows(rows); f.flush(); errors+=sum(r['mismatches'] for r in rows)
                    print(f'{family} n={n} trial={trial}: {sum(r["mismatches"] for r in rows)} mismatches',flush=True)
    args.output.with_suffix('.environment.txt').write_text(f'{platform.platform()}\nPython {platform.python_version()}\nNetworkX {nx.__version__}\ncryptography {cryptography.__version__}\n{vars(args)}\n')
    return bool(errors)
if __name__=='__main__': raise SystemExit(main())
