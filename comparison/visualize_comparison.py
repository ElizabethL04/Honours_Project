"""Plot median benchmark measurements by graph family and scheme."""
import csv, argparse
from pathlib import Path
from statistics import median
import matplotlib.pyplot as plt

def main():
    base=Path(__file__).resolve().parent
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--input',type=Path,default=base/'comparison_results.csv'); p.add_argument('--no-show',action='store_true'); args=p.parse_args()
    with args.input.open() as f: rows=list(csv.DictReader(f))
    if not rows: p.error('empty CSV')
    out=base/'figures'; out.mkdir(exist_ok=True)
    for name,metrics in [('storage',[('private_assignments','Private key assignments'),('private_bytes','Private bytes'),('public_bytes','Public bytes'),('total_bytes','Total bytes')]),('runtime',[('setup_us','Setup (µs)'),('retrieval_us','Key access (µs)'),('encrypt_us','Encryption (µs)'),('decrypt_us','Decryption (µs)')])]:
        families=list(dict.fromkeys(r['family'] for r in rows)); fig,axes=plt.subplots(len(families),4,figsize=(14,2.6*len(families)),squeeze=False,layout='constrained')
        for family,axs in zip(families,axes):
            for ax,(field,label) in zip(axs,metrics):
                for scheme in ('direct','akl_taylor'):
                    subset=[r for r in rows if r['family']==family and r['scheme']==scheme]; sizes=sorted({int(r['entities']) for r in subset}); ax.plot(sizes,[median(float(r[field]) for r in subset if int(r['entities'])==n) for n in sizes],marker='o',label=scheme)
                ax.set_title(f'{family}: {label}',fontsize=9); ax.set_xlabel('Entities'); ax.grid(alpha=.2)
                if name=='runtime': ax.set_yscale('log')
        axes[0,0].legend(fontsize=8); fig.savefig(out/f'comparison_{name}.png',dpi=150)
        if not args.no_show: plt.show()
        plt.close(fig)
if __name__=='__main__': main()
