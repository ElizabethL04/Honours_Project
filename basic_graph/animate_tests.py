"""Animate real decryption attempts; preserve the existing static visualization."""
import argparse
from pathlib import Path
import unittest
import networkx as nx
import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation, PillowWriter
from matplotlib.colors import ListedColormap
from cryptography.fernet import InvalidToken
from test_scheme import Tests
from encryption import encrypt, decrypt, cipher


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-show', action='store_true')
    parser.add_argument('--output', type=Path, default=Path('test_animation.gif'))
    args = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    Tests.setUpClass()
    nodes, edges = Tests.nodes, Tests.edges
    ca, pub, classes = Tests.ca, Tests.pub, Tests.classes
    graph = nx.DiGraph(edges)
    attempts = []
    for s in nodes:
        token = encrypt(ca.issue(classes[s]), b'animation test', pub)
        for r in nodes:
            cred = ca.issue(classes[r])
            expected = nx.has_path(graph, s, r)
            try:
                success = decrypt(cred, classes[s], token, pub) == b'animation test'
            except (ValueError, InvalidToken):
                success = False
            wrong_key_rejected = True
            if not expected:
                try:
                    cipher(cred.secret, pub.modulus).decrypt(token)
                    wrong_key_rejected = False
                except InvalidToken:
                    pass
            status = 3 if success != expected or not wrong_key_rejected else 2 if success else 1
            attempts.append((s, r, status))
    fig, (ax, mx) = plt.subplots(1, 2, figsize=(10, 5.5))
    fig.subplots_adjust(top=.83, bottom=.25, wspace=.35)
    fig.suptitle('Akl–Taylor | Animated access-control tests', fontsize=17, fontweight='bold')
    detail = fig.text(.5,.13,'',ha='center',fontsize=11)
    footer = fig.text(.5,.045,'',ha='center',fontsize=10)
    pos = {'A':(0,0),'B':(-1,1),'C':(1,1),'D':(0,2)}
    palette = ['#e5e7eb','#f4c7c3','#b7dfc4','#f5d478']
    def update(frame):
        index = min(frame//3, len(attempts)-1)
        phase = frame%3 if frame < len(attempts)*3 else 2
        s,r,status = attempts[index]
        ax.clear(); mx.clear()
        nx.draw_networkx(graph,pos,ax=ax,node_color=['#fbbf24' if n==s else '#93c5fd' if n==r else '#e5e7eb' for n in nodes],node_size=1100,arrowsize=18,font_weight='bold')
        ax.set_xlim(-1.5,1.5); ax.set_ylim(-.5,2.5); ax.axis('off')
        ax.set_title(f'Source {s}  →  Receiver {r}\nSolid arrows: permitted policy flows')
        if phase >= 1:
            if s != r:
                ax.annotate('',xy=pos[r],xytext=pos[s],arrowprops=dict(arrowstyle='->',linestyle='--',color='#7c3aed',lw=2,connectionstyle='arc3,rad=.23',shrinkA=20,shrinkB=20))
            ax.text(.5,.02,'Ciphertext delivered (simulated)',transform=ax.transAxes,ha='center',color='#7c3aed')
        matrix = [[0]*len(nodes) for _ in nodes]
        completed = index + int(phase==2)
        for a,b,v in attempts[:completed]: matrix[nodes.index(a)][nodes.index(b)] = v
        mx.imshow(matrix,cmap=ListedColormap(palette),vmin=0,vmax=3)
        mx.set_xticks(range(len(nodes)),nodes); mx.set_yticks(range(len(nodes)),nodes)
        mx.set_xlabel('Receiver'); mx.set_ylabel('Source'); mx.set_title('Observed decryption results')
        for i,row in enumerate(matrix):
            for j,v in enumerate(row): mx.text(j,i,['Pending','Blocked','Decrypted','Mismatch'][v],ha='center',va='center',fontsize=9)
        a,b = pub.exponents[classes[s]],pub.exponents[classes[r]]
        if phase==0: message=f'{s} encrypts a message with its class key.'
        elif phase==1: message=f'{r} receives ciphertext and checks exponent ratio {a}/{b}.'
        else: message=f'{r}: ratio {a}/{b} = {a//b if a%b==0 else "non-integer"} | '+['','Blocked (expected)','Decrypted (expected)','Unexpected result'][status]
        detail.set_text(message)
        counts=[sum(v==k for _,_,v in attempts[:completed]) for k in (2,1,3)]
        footer.set_text(f'{completed}/16 attempts | {counts[0]} decrypted | {counts[1]} blocked | {counts[2]} mismatches | Unit tests: {result.testsRun-len(result.failures)-len(result.errors)-len(result.skipped)}/{result.testsRun} passed')
    animation=FuncAnimation(fig,update,frames=len(attempts)*3+5,interval=650,repeat=True,cache_frame_data=False)
    args.output = Path(__file__).resolve().parent / 'figures' / args.output.name
    args.output.parent.mkdir(parents=True, exist_ok=True)
    animation.save(args.output,writer=PillowWriter(fps=1.5),dpi=90)
    print(f'Saved {args.output}')
    if not args.no_show: plt.show()
    else: plt.close(fig)

if __name__=='__main__':
    main()
