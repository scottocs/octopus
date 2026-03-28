package aleabft

import "github.com/scottocs/octopus/common/network"

func (n *Node) broadcastMessage(msg interface{}, msgTag uint8) error {
	return network.BroadcastMessage(msg, msgTag, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

func (n *Node) sendMessage(msg interface{}, msgTag uint8, target string) error {
	return network.SendMessage(msg, msgTag, target, n.PrivateKey, n.ClusterAddr, n.ClusterPort, n.Trans)
}

func (n *Node) broadcastFillGap(proposerID uint64, slot uint64) error {
	msg := FillGapMsg{
		Sender:     n.Name,
		ProposerID: proposerID,
		Slot:       slot,
	}
	return n.broadcastMessage(msg, FillGapTag)
}

func (n *Node) sendFiller(target string, filler FillerMsg) error {
	return n.sendMessage(filler, FillerTag, target)
}
