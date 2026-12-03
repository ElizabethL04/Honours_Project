"""Animate actual decryption outcomes for each scalability graph family."""
import argparse
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parent))
import networkx as nx
import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation, PillowWriter
from matplotlib.colors import ListedColormap, BoundaryNorm
from matplotlib.patches import Patch
from cryptography.fernet import InvalidToken
from test_scalability import FAMILIES, make_graph
from policy import build_policy
from akl_taylor import Authority, derive
from encryption import encrypt, decrypt, cipher


def measure(g):
    classes, labels = build_policy(list(g), list(g.edges))
    authority = Authority(labels)
    public = authority.public
    credentials = {c: authority.issue(c) for c in labels}
    outcomes = []
    message = b'animation test'
    for s in g:
        source = classes[s]
        token = encrypt(credentials[source], message, public)
        for r in g:
            cred = credentials[classes[r]]
            expected = nx.has_path(g, s, r)
            if expected:
                try:
                    ok = (derive(cred, source, public) == credentials[source].secret
                          and decrypt(cred, source, token, public) == message)
                except (ValueError, InvalidToken):
                    ok = False
                status = 2 if ok else 3
            else:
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
                status = 1 if denied and rejected else 3
            outcomes.append((s, r, status))
    return outcomes, len(labels)


def animate(family, n, seed, fps, output):
    g = make_graph(family, n, seed)
    outcomes, classes = measure(g)
    pos = nx.spring_layout(g, seed=seed)
    if family == 'chain':
        pos = {i: (i % 5, -(i // 5)) for i in g}
    elif family == 'tree':
        pos = {i: ((i+1-2**((i+1).bit_length()-1)+.5)/2**((i+1).bit_length()-1), -((i+1).bit_length()-1)) for i in g}
    colors = ['#e5e7eb', '#efaaaa', '#a7dcb8', '#f4ca64']
    cmap = ListedColormap(colors)
    norm = BoundaryNorm([-.5,.5,1.5,2.5,3.5], 4)
    fig, (ax, mx) = plt.subplots(1, 2, figsize=(10, 5.4))
    fig.subplots_adjust(top=.83, bottom=.19, wspace=.32)
    fig.suptitle(f'{family.replace("_", " ").title()} | {n} entities | {classes} security classes', fontsize=16)
    footer = fig.text(.5,.105,'',ha='center',fontsize=11)
    fig.legend(handles=[Patch(color=c,label=l) for c,l in zip(colors,['Pending','Blocked','Decrypted','Mismatch'])],loc='lower center',ncol=4,frameon=False)
    # Group attempts for larger graphs to keep GIF duration manageable.
    batch = max(1, (len(outcomes)+119)//120)
    ends = [0] + list(range(batch,len(outcomes),batch)) + [len(outcomes)]
    def draw(frame):
        end = ends[min(frame,len(ends)-1)]
        ax.clear(); mx.clear()
        matrix = [[0]*n for _ in range(n)]
        for s,r,status in outcomes[:end]:
            matrix[s][r] = status
        s,r,status = outcomes[end-1] if end else (-1,-1,0)
        node_colors = ['#a78bfa' if i==s==r else '#60a5fa' if i==s else '#fbbf24' if i==r else '#dbeafe' for i in g]
        nx.draw_networkx(g,pos,ax=ax,node_color=node_colors,node_size=420 if n<=15 else 180,font_size=8,arrowsize=12,edge_color='#64748b',width=.8,connectionstyle='arc3,rad=0.08')
        ax.set_title('Policy graph (blue: source; gold: receiver)'); ax.axis('off')
        mx.imshow(matrix,cmap=cmap,norm=norm,interpolation='nearest')
        ticks = list(range(n)) if n<=15 else list(range(0,n,max(1,n//10)))
        mx.set_xticks(ticks); mx.set_yticks(ticks)
        mx.set_xlabel('Receiver'); mx.set_ylabel('Source'); mx.set_title('Measured decryption outcomes')
        if end:
            mx.add_patch(plt.Rectangle((r-.5,s-.5),1,1,fill=False,edgecolor='#2563eb',linewidth=2))
        counts = [sum(x[2]==v for x in outcomes[:end]) for v in (1,2,3)]
        detail = 'Ready' if not end else f'Latest: {s} → {r}: '+['Pending','Blocked','Decrypted','Mismatch'][status]
        footer.set_text(f'{detail} | {end}/{len(outcomes)} attempts\n{counts[1]} decrypted · {counts[0]} blocked · {counts[2]} mismatches')
    animation = FuncAnimation(fig,draw,frames=len(ends)+max(1,int(fps*2)),interval=1000/fps,repeat=True,cache_frame_data=False)
    animation.save(output,writer=PillowWriter(fps=fps),dpi=75)
    plt.close(fig)
    print(f'Saved {output}',flush=True)
    return sum(status==3 for _,_,status in outcomes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--size',type=int,default=10)
    parser.add_argument('--families',nargs='+',choices=FAMILIES,default=FAMILIES)
    parser.add_argument('--seed',type=int,default=4106)
    parser.add_argument('--fps',type=float,default=5)
    args = parser.parse_args()
    if args.size<1 or args.fps<=0:
        parser.error('size and fps must be positive')
    output = BASE / 'figures'
    output.mkdir(parents=True,exist_ok=True)
    errors = sum(animate(f,args.size,args.seed,args.fps,output/f'{f}_{args.size}.gif') for f in args.families)
    return int(errors>0)

if __name__ == '__main__':
    raise SystemExit(main())
