"""Plot measured correctness and graph structure from the experiment CSV."""
import argparse
import csv
from pathlib import Path
import matplotlib.pyplot as plt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    base_dir = Path(__file__).resolve().parent
    figures_dir = base_dir / 'figures'
    figures_dir.mkdir(parents=True, exist_ok=True)

    parser.add_argument('--input', type=Path, default=base_dir / 'scalability_results.csv')
    parser.add_argument('--output', type=Path, default=figures_dir / 'scalability_results.png')
    parser.add_argument('--no-show', action='store_true')
    args = parser.parse_args()
    with args.input.open(newline='', encoding='utf-8') as f:
        rows = list(csv.DictReader(f))
    if not rows:
        parser.error('CSV contains no results')
    families = list(dict.fromkeys(r['family'] for r in rows))
    fig, axes = plt.subplots(2, 2, figsize=(12, 8), layout='constrained')
    metrics = [('correctness_pct', 'Correctness (%)'), ('security_classes', 'Security classes'),
               ('authorized_pairs', 'Authorized pairs'), ('unauthorized_pairs', 'Unauthorized pairs')]
    for ax, (field, label) in zip(axes.flat, metrics):
        for family in families:
            subset = sorted((r for r in rows if r['family'] == family), key=lambda r: int(r['entities']))
            ax.plot([int(r['entities']) for r in subset], [float(r[field]) for r in subset],
                    marker='o', label=family.replace('_', ' '))
        ax.set(xlabel='Entities', ylabel=label, title=label)
        ax.grid(alpha=.25)
        if field == 'correctness_pct':
            ax.set_ylim(min(95, min(float(r[field]) for r in rows)-1), 101)
            ax.text(.02, .05, 'Identical results overlap', transform=ax.transAxes, fontsize=9)
        else:
            ax.set_ylim(bottom=0)
    axes[0, 1].legend(fontsize=8)
    fig.suptitle('Akl–Taylor: graph scalability and functional correctness', fontsize=16)
    args.output = Path(__file__).resolve().parent / 'figures' / args.output.name
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.output, dpi=180, bbox_inches='tight')
    print(f'Saved figure to: {args.output}')

    if not args.no_show:
        plt.show()

    plt.close(fig)


if __name__ == '__main__':
    main()
