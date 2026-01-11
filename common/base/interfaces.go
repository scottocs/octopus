package base

// BFTProtocol defines the common interface for all BFT protocol implementations
type BFTProtocol interface {
	// Initialize initializes the protocol with configuration
	Initialize() error

	// Start starts the protocol execution
	Start() error

	// Stop stops the protocol execution
	Stop() error

	// GetLedgerHeight returns the current ledger height
	GetLedgerHeight() uint64
}

// Ledger defines the common interface for ledger implementations
type Ledger interface {
	// AddBlock adds a block to the ledger
	AddBlock(epoch uint64, proposerID uint64, block interface{}) error

	// GetBlock retrieves a block from the ledger
	GetBlock(epoch uint64, proposerID uint64) (interface{}, error)

	// GetHeight returns the current ledger height
	GetHeight() uint64

	// GetBlockStatus returns the status of a block
	GetBlockStatus(epoch uint64, proposerID uint64) uint8
}
