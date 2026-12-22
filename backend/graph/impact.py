import networkx as nx


def impact(graph, service_id):
    g = nx.DiGraph()
    g.add_nodes_from(n["id"] for n in graph["nodes"])
    g.add_edges_from((e["source_id"], e["target_id"]) for e in graph["edges"])
    if service_id not in g:
        return []
    return sorted(nx.ancestors(g, service_id) | nx.descendants(g, service_id))
