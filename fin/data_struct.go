package fin

import "github.com/scottocs/octopus/common/base"

type group struct {
	echoes map[string]bool
	ready  map[string]bool
	shards [][]byte
	root   string
	size   int
}

func newGroup(root string, size, n int) *group {
	return &group{echoes: map[string]bool{}, ready: map[string]bool{}, shards: make([][]byte, n), root: root, size: size}
}

type reliable struct {
	groups                         map[string]*group
	echoSent, readySent, delivered bool
}

type weak struct {
	groups              map[string]*group
	value               []bool
	digest              string
	echoSent, readySent bool
	output              string
}

type epoch struct {
	payload          map[uint64]*base.Block
	certified        map[uint64]int64
	rbc              map[uint64]*reliable
	wrbc             map[uint64]*weak
	replies          map[string]bool
	proposed         bool
	view             uint64
	leader           int
	elected, started bool
	decision         *int
	agreement        int64
}

func (n *Node) at(e uint64) *epoch {
	s := n.epochs[e]
	if s == nil {
		s = &epoch{payload: map[uint64]*base.Block{}, certified: map[uint64]int64{}, rbc: map[uint64]*reliable{}, wrbc: map[uint64]*weak{}, replies: map[string]bool{}, leader: -1}
		n.epochs[e] = s
	}
	return s
}

func (n *Node) weakAt(s *epoch, p uint64) *weak {
	w := s.wrbc[p]
	if w == nil {
		w = &weak{groups: map[string]*group{}}
		s.wrbc[p] = w
	}
	return w
}
