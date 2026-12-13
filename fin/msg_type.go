package fin

type broadcast struct {
	Proposer uint64
	Phase    string
	Root     string
	Size     int
	Index    int
	Shard    []byte
	Branch   [][]byte
	Bitmap   []bool
}
