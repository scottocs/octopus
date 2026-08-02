SUPPORTED_NODE_COUNTS = (8, 16, 32, 64, 96)

# Geographically dispersed order over the fixed WAN8 region indices. Repeating
# this order by layer keeps omitted crash nodes as balanced as possible.
FAULT_REGION_ORDER = (0, 4, 2, 6, 1, 5, 3, 7)


class TopologyError(ValueError):
    pass


def validate_node_count(node_count, region_count=8):
    node_count = int(node_count)
    if node_count not in SUPPORTED_NODE_COUNTS:
        raise TopologyError(
            "node count must be one of: "
            + ", ".join(str(value) for value in SUPPORTED_NODE_COUNTS)
        )
    if int(region_count) != 8 or node_count % int(region_count):
        raise TopologyError("WAN scale nodes must divide evenly across eight regions")
    return node_count


def maximum_faults(node_count):
    node_count = validate_node_count(node_count)
    return (node_count - 1) // 3


def balanced_faulty_nodes(node_count, fault_count):
    node_count = validate_node_count(node_count)
    fault_count = int(fault_count)
    maximum = maximum_faults(node_count)
    if fault_count < 0 or fault_count > maximum:
        raise TopologyError(
            f"fault count must be between 0 and {maximum} for n={node_count}"
        )
    ordered = []
    layers = node_count // 8
    for layer in range(layers):
        ordered.extend(layer * 8 + region for region in FAULT_REGION_ORDER)
    return tuple(sorted(ordered[:fault_count]))


def validate_faulty_nodes(node_count, faulty_nodes):
    node_count = validate_node_count(node_count)
    values = tuple(sorted(int(value) for value in faulty_nodes))
    if len(values) != len(set(values)):
        raise TopologyError("faulty node IDs must be unique")
    if len(values) > maximum_faults(node_count):
        raise TopologyError("faulty node count exceeds the BFT bound")
    if any(value < 0 or value >= node_count for value in values):
        raise TopologyError("faulty node ID is outside the logical committee")
    return values


def node_ids_by_region(node_count, faulty_nodes=(), region_count=8):
    node_count = validate_node_count(node_count, region_count=region_count)
    faulty = set(validate_faulty_nodes(node_count, faulty_nodes))
    return tuple(
        tuple(
            node_id
            for node_id in range(region_index, node_count, region_count)
            if node_id not in faulty
        )
        for region_index in range(region_count)
    )


def active_node_ids(node_count, faulty_nodes=()):
    faulty = set(validate_faulty_nodes(node_count, faulty_nodes))
    return tuple(node_id for node_id in range(int(node_count)) if node_id not in faulty)


def fault_placeholder_ip(node_id):
    node_id = int(node_id)
    if node_id < 0 or node_id >= 254:
        raise TopologyError("fault placeholder node ID must fit in TEST-NET-1")
    return f"192.0.2.{node_id + 1}"
