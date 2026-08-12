package octopus

import (
	"reflect"
	"testing"

	"github.com/scottocs/octopus/common/base"
)

func TestOctopusVALTargetsRotateWithoutIncludingSelf(t *testing.T) {
	node := &Node{BaseNode: &base.BaseNode{
		Name: "node0",
		ClusterAddr: map[string]string{
			"node3": "10.0.0.3",
			"node0": "10.0.0.0",
			"node2": "10.0.0.2",
			"node1": "10.0.0.1",
		},
		ClusterIndex: map[string]uint64{
			"node0": 0,
			"node1": 1,
			"node2": 2,
			"node3": 3,
		},
	}}

	if got, want := node.octopusVALTargets(0), []string{"node1", "node2", "node3"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("epoch 0 targets = %v, want %v", got, want)
	}
	if got, want := node.octopusVALTargets(1), []string{"node2", "node3", "node1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("epoch 1 targets = %v, want %v", got, want)
	}
	if got, want := node.octopusVALTargets(2), []string{"node3", "node1", "node2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("epoch 2 targets = %v, want %v", got, want)
	}
}

func TestOctopusPacerPhaseUsesActiveNodeRank(t *testing.T) {
	node := &Node{BaseNode: &base.BaseNode{
		Name: "node4",
		ClusterAddr: map[string]string{
			"node0": "10.0.0.0",
			"node4": "10.0.0.4",
			"node7": "10.0.0.7",
		},
		ClusterIndex: map[string]uint64{
			"node0": 0,
			"node4": 4,
			"node7": 7,
		},
	}}
	if got, want := node.octopusPacerPhase(), 1.0/3.0; got != want {
		t.Fatalf("phase = %v, want %v", got, want)
	}
}
