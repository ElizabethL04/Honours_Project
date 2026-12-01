import networkx as nx

def build_policy(entities, channels):
    g = nx.DiGraph()
    g.add_nodes_from(entities)
    g.add_edges_from(channels)
    groups = sorted(tuple(sorted(c)) for c in nx.strongly_connected_components(g))
    classes = {x:c for c in groups for x in c}
    dag = nx.DiGraph()
    dag.add_nodes_from(groups)
    dag.add_edges_from((classes[a],classes[b]) for a,b in g.edges if classes[a]!=classes[b])
    return classes, {c:nx.ancestors(dag,c)|{c} for c in groups}
