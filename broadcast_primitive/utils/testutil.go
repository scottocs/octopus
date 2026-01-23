// Package testutil provides common testing utilities for broadcast primitive tests.
package utils

import (
	"context"
	"crypto/ed25519"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/scottocs/octopus/conn"
	"github.com/scottocs/octopus/sign"
	"go.dedis.ch/kyber/v3/share"
)

// TestConfig holds common test configuration parameters.
type TestConfig struct {
	N         int           // Total number of nodes
	F         int           // Maximum faulty nodes
	Threshold int           // Threshold for threshold signatures
	Timeout   time.Duration // Default timeout for test operations
	LogLevel  int           // Logging verbosity level
}

// DefaultConfig returns a standard 4-node test configuration.
func DefaultConfig() TestConfig {
	return TestConfig{
		N:         4,
		F:         1,
		Threshold: 3, // n - f
		Timeout:   15 * time.Second,
		LogLevel:  1,
	}
}

// ConfigWithThreshold returns a config with custom threshold calculation.
func ConfigWithThreshold(n, f int, thresholdFunc func(n, f int) int) TestConfig {
	return TestConfig{
		N:         n,
		F:         f,
		Threshold: thresholdFunc(n, f),
		Timeout:   15 * time.Second,
		LogLevel:  1,
	}
}

// ThresholdNMinusF returns n - f (used by ABA, CBC).
func ThresholdNMinusF(n, f int) int { return n - f }

// Threshold2FPlus1 returns 2f + 1 (used by PB, LE).
func Threshold2FPlus1(n, f int) int { return 2*f + 1 }

// ClusterInfo holds all cluster-related information for tests.
type ClusterInfo struct {
	Addrs              []string          // Full addresses (host:port)
	ClusterAddr        map[string]string // name -> host
	ClusterPort        map[string]int    // name -> port
	ClusterAddrWithIdx map[string]uint8  // addr:port -> index
	NodeNames          []string          // Node names
	Transports         []*conn.NetworkTransport
}

// NewClusterInfo creates a new cluster with the given number of nodes and message types.
func NewClusterInfo(t *testing.T, n int, msgTypes map[uint8]reflect.Type) *ClusterInfo {
	t.Helper()

	ci := &ClusterInfo{
		Addrs:              make([]string, n),
		ClusterAddr:        make(map[string]string, n),
		ClusterPort:        make(map[string]int, n),
		ClusterAddrWithIdx: make(map[string]uint8, n),
		NodeNames:          make([]string, n),
		Transports:         make([]*conn.NetworkTransport, n),
	}

	// Create transports and collect addresses
	for i := 0; i < n; i++ {
		trans, err := conn.NewTCPTransport("127.0.0.1:0", 2*time.Second, nil, 8, msgTypes)
		if err != nil {
			t.Fatalf("failed to create transport for node %d: %v", i, err)
		}
		trans.MsgChan() // Ensure initialized
		ci.Transports[i] = trans
		ci.Addrs[i] = trans.LocalAddr()
	}

	// Build cluster maps
	for i, addr := range ci.Addrs {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("invalid local addr %q: %v", addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("invalid port in %q: %v", addr, err)
		}

		name := "node" + strconv.Itoa(i)
		ci.NodeNames[i] = name
		ci.ClusterAddr[name] = host
		ci.ClusterPort[name] = port
		ci.ClusterAddrWithIdx[addr] = uint8(i)
	}

	return ci
}

// Close closes all transports in the cluster.
func (ci *ClusterInfo) Close() {
	for _, tr := range ci.Transports {
		if tr != nil {
			_ = tr.Close()
		}
	}
}

// KeySet holds cryptographic keys for a test cluster.
type KeySet struct {
	PrivateKeys []ed25519.PrivateKey
	PublicKeys  []ed25519.PublicKey
	TSShares    []*share.PriShare
	TSPubKey    *share.PubPoly
}

// NewKeySet generates keys for n nodes with the given threshold.
func NewKeySet(n, threshold int) *KeySet {
	ks := &KeySet{
		PrivateKeys: make([]ed25519.PrivateKey, n),
		PublicKeys:  make([]ed25519.PublicKey, n),
	}

	// Generate ED25519 keys
	for i := 0; i < n; i++ {
		pri, pub := sign.GenED25519Keys()
		ks.PrivateKeys[i] = pri
		ks.PublicKeys[i] = pub
	}

	// Generate threshold signature keys
	ks.TSShares, ks.TSPubKey = sign.GenTSKeys(threshold, n)

	return ks
}

// TestResult represents the outcome of a single node's test operation.
type TestResult struct {
	NodeIdx int
	Success bool
	Value   interface{}
	Error   error
}

// ResultCollector collects test results from multiple goroutines.
type ResultCollector struct {
	ResultCh chan TestResult
	Expected int
}

// NewResultCollector creates a new result collector expecting n results.
func NewResultCollector(expected int) *ResultCollector {
	return &ResultCollector{
		ResultCh: make(chan TestResult, expected),
		Expected: expected,
	}
}

// CollectAll waits for all expected results or timeout.
func (rc *ResultCollector) CollectAll(t *testing.T, timeout time.Duration) []TestResult {
	t.Helper()

	results := make([]TestResult, 0, rc.Expected)
	deadline := time.After(timeout)

	for len(results) < rc.Expected {
		select {
		case r := <-rc.ResultCh:
			results = append(results, r)
		case <-deadline:
			t.Fatalf("timeout waiting for results: got %d/%d", len(results), rc.Expected)
		}
	}

	return results
}

// VerifyAllSuccess checks that all results were successful.
func (rc *ResultCollector) VerifyAllSuccess(t *testing.T, results []TestResult) {
	t.Helper()

	for _, r := range results {
		if !r.Success {
			t.Errorf("node %d failed: %v", r.NodeIdx, r.Error)
		}
	}
}

// VerifyConsensus checks that all successful results have the same value.
func VerifyConsensus[T comparable](t *testing.T, results []TestResult, extractor func(interface{}) T) {
	t.Helper()

	var firstValue *T
	for _, r := range results {
		if !r.Success {
			continue
		}
		val := extractor(r.Value)
		if firstValue == nil {
			firstValue = &val
		} else if *firstValue != val {
			t.Fatalf("consensus violation: expected %v, got %v", *firstValue, val)
		}
	}
}

// DispatcherConfig holds configuration for message dispatching.
type DispatcherConfig struct {
	Ctx       context.Context
	Transport *conn.NetworkTransport
	Handlers  map[uint8]func(interface{})
}

// StartGenericDispatcher starts a dispatcher that routes messages based on RpcType.
func StartGenericDispatcher(cfg DispatcherConfig) {
	go func() {
		for {
			select {
			case <-cfg.Ctx.Done():
				return
			case msg := <-cfg.Transport.MsgChan():
				if handler, ok := cfg.Handlers[msg.RpcType]; ok {
					handler(msg.Msg)
				}
			}
		}
	}()
}

// WaitForDecision waits for a value on a channel with timeout.
func WaitForDecision[T any](ch <-chan T, timeout time.Duration) (T, bool) {
	select {
	case val := <-ch:
		return val, true
	case <-time.After(timeout):
		var zero T
		return zero, false
	}
}

// TestHarness provides a complete test setup.
type TestHarness struct {
	T       *testing.T
	Config  TestConfig
	Cluster *ClusterInfo
	Keys    *KeySet
	Ctx     context.Context
	Cancel  context.CancelFunc
}

// NewTestHarness creates a new test harness with the given configuration.
func NewTestHarness(t *testing.T, cfg TestConfig, msgTypes map[uint8]reflect.Type) *TestHarness {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	cluster := NewClusterInfo(t, cfg.N, msgTypes)
	keys := NewKeySet(cfg.N, cfg.Threshold)

	return &TestHarness{
		T:       t,
		Config:  cfg,
		Cluster: cluster,
		Keys:    keys,
		Ctx:     ctx,
		Cancel:  cancel,
	}
}

// Cleanup releases all resources.
func (th *TestHarness) Cleanup() {
	th.Cancel()
	th.Cluster.Close()
}

// SkipNode returns a slice of indices excluding the given index.
func SkipNode(n, skip int) []int {
	result := make([]int, 0, n-1)
	for i := 0; i < n; i++ {
		if i != skip {
			result = append(result, i)
		}
	}
	return result
}

// AllNodes returns a slice of all node indices.
func AllNodes(n int) []int {
	result := make([]int, n)
	for i := 0; i < n; i++ {
		result[i] = i
	}
	return result
}
