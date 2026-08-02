package base

import "testing"

func TestConfigureSilentFaultsPreservesCommitteeAndFiltersPeers(t *testing.T) {
	node := &BaseNode{
		NodeNum: 4,
		ClusterIndex: map[string]uint64{
			"node0": 0,
			"node1": 1,
			"node2": 2,
			"node3": 3,
		},
		ClusterAddr: map[string]string{
			"node0": "10.0.0.1",
			"node1": "10.0.0.2",
			"node2": "10.0.0.3",
			"node3": "10.0.0.4",
		},
		ClusterPort: map[string]int{
			"node0": 9000,
			"node1": 9000,
			"node2": 9000,
			"node3": 9000,
		},
		ClusterAddrWithPorts: map[string]uint8{
			"10.0.0.1:9000": 0,
			"10.0.0.2:9000": 1,
			"10.0.0.3:9000": 2,
			"10.0.0.4:9000": 3,
		},
	}

	node.ConfigureSilentFaults(2, []int{0, 3})

	if node.NodeNum != 4 || node.ActiveNodeCount() != 2 {
		t.Fatalf("committee/active counts = %d/%d, want 4/2", node.NodeNum, node.ActiveNodeCount())
	}
	if len(node.ClusterIndex) != 4 {
		t.Fatalf("logical committee membership changed: %v", node.ClusterIndex)
	}
	if len(node.ClusterAddr) != 2 || node.ClusterAddr["node1"] == "" || node.ClusterAddr["node2"] == "" {
		t.Fatalf("active outbound peers = %v, want node1 and node2", node.ClusterAddr)
	}
	if _, exists := node.ClusterAddr["node0"]; exists {
		t.Fatalf("silent node0 remained in outbound peers: %v", node.ClusterAddr)
	}
	if _, exists := node.ClusterAddrWithPorts["10.0.0.4:9000"]; exists {
		t.Fatalf("silent node3 remained in address lookup: %v", node.ClusterAddrWithPorts)
	}
}
