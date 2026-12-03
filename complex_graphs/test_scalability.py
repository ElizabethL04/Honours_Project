"""Exhaustive entity-pair correctness experiments on reproducible graph families."""
import argparse
import csv
import random
from pathlib import Path
import networkx as nx
from cryptography.fernet import InvalidToken
import sys
from pathlib import Path
from cryptography.fernet import InvalidToken
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from policy import build_policy
from akl_taylor import Authority, derive
from encryption import encrypt, decrypt, cipher

FAMILIES = ('chain', 'tree', 'sparse_dag', 'dense_dag', 'cyclic', 'disconnected')
DEFAULT_SIZES = (10, 25, 50, 100)


def make_graph(family, n, seed=4106):
    if n < 1:
        raise ValueError('Graph size must be positive')
    g = nx.DiGraph()
    g.add_nodes_from(range(n))
    rng = random.Random(seed)
    if family == 'chain':
        g.add_edges_from((i, i+1) for i in range(n-1))
    elif family == 'tree':
        g.add_edges_from(((i-1)//2, i) for i in range(1, n))
    elif family in ('sparse_dag', 'dense_dag'):
        probability = min(1, 3/n) if family == 'sparse_dag' else 0.65
        g.add_edges_from((i, j) for i in range(n) for j in range(i+1, n)
                         if rng.random() < probability)
    elif family == 'cyclic':
        # SCCs of up to five entities, connected in one direction.
        for start in range(0, n, 5):
            group = list(range(start, min(start+5, n)))
            if len(group) > 1:
                g.add_edges_from(zip(group, group[1:] + group[:1]))
            if start:
                g.add_edge(start-1, start)
    elif family == 'disconnected':
        # Separate chains, with the final entity isolated.
        g.add_edges_from((i, i+1) for i in range(n-2) if (i+1)%5)
    else:
        raise ValueError(f'Unknown family: {family}')
    return g


def evaluate(g, family, seed):
    classes, labels = build_policy(list(g), list(g.edges))
    authority = Authority(labels)
    public = authority.public
    credentials = {c: authority.issue(c) for c in labels}
    authorized = unauthorized = succeeded = blocked = wrong_key_rejected = 0
    message = b'scalability test'
    for s in g:
        source = classes[s]
        token = encrypt(credentials[source], message, public)
        reachable = nx.descendants(g, s) | {s}
        for r in g:
            cred = credentials[classes[r]]
            if r in reachable:
                authorized += 1
                try:
                    # Check exact derived secret as well as authenticated plaintext.
                    if (derive(cred, source, public) == credentials[source].secret
                            and decrypt(cred, source, token, public) == message):
                        succeeded += 1
                except (ValueError, InvalidToken):
                    pass
            else:
                unauthorized += 1
                denied = rejected = False
                try:
                    decrypt(cred, source, token, public)
                except ValueError:
                    denied = True
                except InvalidToken:
                    pass
                try:
                    cipher(cred.secret, public.modulus).decrypt(token)
                except InvalidToken:
                    rejected = True
                    wrong_key_rejected += 1
                if denied and rejected:
                    blocked += 1
    total = authorized + unauthorized
    errors = total - succeeded - blocked
    return dict(family=family, entities=len(g), edges=g.number_of_edges(),
                security_classes=len(labels), seed=seed, total_pairs=total,
                authorized_pairs=authorized, unauthorized_pairs=unauthorized,
                successful_decryptions=succeeded, blocked_decryptions=blocked,
                wrong_key_rejections=wrong_key_rejected, mismatches=errors,
                correctness_pct=100*(total-errors)/total)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sizes', nargs='+', type=int, default=DEFAULT_SIZES)
    parser.add_argument('--families', nargs='+', choices=FAMILIES, default=FAMILIES)
    parser.add_argument('--seed', type=int, default=4106)
    base_dir = Path(__file__).resolve().parent
    parser.add_argument('--output', type=Path, default=base_dir / 'scalability_results.csv')
    args = parser.parse_args()
    if any(n < 1 for n in args.sizes):
        parser.error('sizes must be positive')
    rows = []
    for family in args.families:
        for n in args.sizes:
            row = evaluate(make_graph(family, n, args.seed), family, args.seed)
            rows.append(row)
            print(f'{family:14} n={n:4} classes={row["security_classes"]:4} '
                  f'pairs={row["total_pairs"]:6} correctness={row["correctness_pct"]:.2f}%', flush=True)
    with args.output.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f'Saved {args.output}')
    return int(any(row['mismatches'] for row in rows))


if __name__ == '__main__':
    raise SystemExit(main())
