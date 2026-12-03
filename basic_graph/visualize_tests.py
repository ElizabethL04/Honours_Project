"""Run existing tests and visualize fresh decryption attempts. No source edits needed."""
import unittest
from pathlib import Path
import networkx as nx
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap
from cryptography.fernet import InvalidToken
from test_scheme import Tests
from encryption import encrypt, decrypt, cipher


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    failed = {t.id() for t, _ in result.failures + result.errors}
    skipped = {t.id() for t, _ in result.skipped}
    Tests.setUpClass()
    nodes, edges = Tests.nodes, Tests.edges
    ca, pub, classes = Tests.ca, Tests.pub, Tests.classes
    graph = nx.DiGraph(edges)
    matrix, annotations = [], []
    for s in nodes:
        row, labels = [], []
        token = encrypt(ca.issue(classes[s]), b'visual test', pub)
        for r in nodes:
            cred = ca.issue(classes[r])
            expected = nx.has_path(graph, s, r)
            try:
                success = decrypt(cred, classes[s], token, pub) == b'visual test'
            except (ValueError, InvalidToken):
                success = False
            wrong_key_rejected = True
            if not expected:
                try:
                    cipher(cred.secret, pub.modulus).decrypt(token)
                    wrong_key_rejected = False
                except InvalidToken:
                    pass
            ok = success == expected and wrong_key_rejected
            row.append(2 if not ok else int(success))
            labels.append('FAIL' if not ok else 'Decrypted' if success else 'Blocked')
        matrix.append(row)
        annotations.append(labels)
    fig, axes = plt.subplots(1, 3, figsize=(15, 5), gridspec_kw={'width_ratios':[1,1.3,1.2]})
    fig.suptitle('Akl–Taylor | Security test results', fontsize=19, fontweight='bold')
    ax = axes[0]
    pos = {'A':(0,0),'B':(-1,1),'C':(1,1),'D':(0,2)}
    nx.draw_networkx(graph,pos,ax=ax,node_color='#dbeafe',edge_color='#64748b',node_size=1300,arrowsize=22,font_weight='bold')
    ax.set_title('Permitted information flows'); ax.margins(.2); ax.axis('off')
    ax = axes[1]
    ax.imshow(matrix,cmap=ListedColormap(['#f4c7c3','#b7dfc4','#f5d478']),vmin=0,vmax=2)
    ax.set_xticks(range(len(nodes)),nodes); ax.set_yticks(range(len(nodes)),nodes)
    ax.set_xlabel('Receiving entity'); ax.set_ylabel('Source entity'); ax.set_title('Actual decryption attempts')
    for i,row in enumerate(annotations):
        for j,label in enumerate(row): ax.text(j,i,label,ha='center',va='center',fontsize=9)
    ax = axes[2]; ax.axis('off'); ax.set_title('Existing automated tests')
    names = [('test_pairs','All source–receiver pairs'),('test_collusion','Collusion GCD condition'),('test_cycles','Cycles and isolated nodes'),('test_tampering','Tampered ciphertext')]
    for i,(method,label) in enumerate(names):
        tid = Tests(method).id()
        status = 'FAIL' if tid in failed else 'SKIP' if tid in skipped else 'PASS' if result.wasSuccessful() else 'CHECK LOG'
        ax.text(.02,.82-i*.16,label,transform=ax.transAxes,fontsize=11)
        ax.text(.98,.82-i*.16,status,transform=ax.transAxes,ha='right',fontweight='bold',color='#167443' if status=='PASS' else '#a33')
    counts = [sum(row.count(i) for row in matrix) for i in range(3)]
    fig.text(.5,.035,f'{counts[1]} authorized decryptions | {counts[0]} expected blocks | {counts[2]} mismatches. Functional tests, not a security proof.',ha='center',fontsize=11)
    fig.tight_layout(rect=[0, .08, 1, .9])
    output = Path(__file__).resolve().parent.parent / 'basic_graph' / 'figures' / 'test_results.png'
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output, dpi=180, bbox_inches='tight')
    print(f'Saved figure to: {output}')
    plt.show()
if __name__ == '__main__':
    main()
