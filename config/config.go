/*
Package config implements the type to pass the arguments to the node
and implements a function to load the parameters from a configuration file.
*/
package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/viper"
	"go.dedis.ch/kyber/v4/share"
	"octopus/sign"
)

// Config defines a type to describe the configuration.
type Config struct {
	Name                    string
	MaxPool                 int
	ClusterIndex            map[string]int    // map from name to proposer index
	ClusterAddr             map[string]string // map from name to address
	ClusterPort             map[string]int    // map from name to port
	ClusterAddrWithPorts    map[string]uint8
	RPCPort                 map[string]int
	RPCAddrWithPorts        map[string]uint8
	PublicKeyMap            map[string]ed25519.PublicKey
	PrivateKey              ed25519.PrivateKey
	TsPublicKey             *share.PubPoly
	TsPrivateKey            *share.PriShare
	LogLevel                int
	IsFaulty                bool
	FaultyNumber            int   // configured silent faults for this experiment
	FaultyNodes             []int // stable logical node IDs that never participate
	BatchSize               int
	Round                   int
	Protocol                string
	UseThresholdCrypto      bool // whether to use threshold signatures (default: true)
	TxSize                  int  // transaction size in bytes (default: 200)
	AbaRowThreshold         int  // octopus: number of consecutive columns in one root ABA (default: 2)
	OctopusLookahead        int  // benchmark ablation, default 1
	OctopusZeroDelayMS      *int // nil keeps the Octopus package default
	OctopusRootZeroDelayMS  *int // nil inherits OctopusZeroDelayMS
	ProducerSpace           int  // octopus: production window in columns (default: 4, enlarged if needed)
	OctopusRootOnlyBestCase bool // octopus experiment: force eligible root ABAs to true and disable row ABAs
	AleaQueueSize           int  // aleabft: maximum locally delivered, not-yet-committed proposals per proposer (default: 1)
}

// NewConfig creates a new variable of type Config for test
func New(name string, maxPool int, clusterIndex map[string]int, clusterAddr map[string]string, clusterPort map[string]int,
	rpcPort map[string]int, clusterAddrWithPorts map[string]uint8, rpcAddrWithPorts map[string]uint8, publicKeyMap map[string]ed25519.PublicKey, privateKey ed25519.PrivateKey, tsPublicKey *share.PubPoly, tsPrivateKey *share.PriShare, logLevel int, isFaulty bool, batchSize int, round int, useThresholdCrypto bool, txSize int) *Config {
	return &Config{
		Name:                 name,
		MaxPool:              maxPool,
		ClusterIndex:         clusterIndex,
		ClusterAddr:          clusterAddr,
		ClusterPort:          clusterPort,
		RPCPort:              rpcPort,
		ClusterAddrWithPorts: clusterAddrWithPorts,
		RPCAddrWithPorts:     rpcAddrWithPorts,
		PublicKeyMap:         publicKeyMap,
		PrivateKey:           privateKey,
		TsPublicKey:          tsPublicKey,
		TsPrivateKey:         tsPrivateKey,
		LogLevel:             logLevel,
		IsFaulty:             isFaulty,
		FaultyNumber:         0,
		FaultyNodes:          nil,
		BatchSize:            batchSize,
		Round:                round,
		UseThresholdCrypto:   useThresholdCrypto,
		TxSize:               txSize,
		AleaQueueSize:        1,
	}
}

const DefaultOctopusBatchWidth = 2

// ReadOctopusDelays distinguishes an absent override from an explicit zero.
// Check both values before generating configs and when loading a node.
func ReadOctopusDelays(v *viper.Viper) (delay, root *int, err error) {
	if !strings.EqualFold(v.GetString("protocol"), "octopus") {
		return nil, nil, nil
	}
	read := func(key string) (*int, error) {
		if !v.IsSet(key) {
			return nil, nil
		}
		ms := v.GetInt(key)
		if ms < 0 {
			return nil, fmt.Errorf("%s must be nonnegative", key)
		}
		return &ms, nil
	}
	delay, err = read("octopus_zero_delay_ms")
	if err != nil {
		return nil, nil, err
	}
	root, err = read("octopus_root_zero_delay_ms")
	return delay, root, err
}

// ReadProducerWindow keeps generation and node startup on the same defaults.
// Even the first batch must have space for its look-ahead without any delivery.
func ReadProducerWindow(v *viper.Viper) (width, space, ahead int, err error) {
	width, space = v.GetInt("aba_row_threshold"), v.GetInt("producer_space")
	if !strings.EqualFold(v.GetString("protocol"), "octopus") {
		if width <= 0 {
			width = 1
		}
		if space <= 0 {
			space = width + 50
		}
		return width, space, 0, nil
	}
	if !v.IsSet("aba_row_threshold") {
		width = DefaultOctopusBatchWidth
	}
	ahead = 1
	if v.IsSet("octopus_lookahead") {
		ahead = v.GetInt("octopus_lookahead")
	}
	if ahead < 1 || ahead > width {
		return 0, 0, 0, errors.New("Octopus requires 1 <= octopus_lookahead <= aba_row_threshold")
	}
	if !v.IsSet("producer_space") {
		space = max(4, width+ahead)
	}
	if space < width || space-width < ahead {
		return 0, 0, 0, errors.New("Octopus requires producer_space >= aba_row_threshold + octopus_lookahead")
	}
	return width, space, ahead, nil
}

// LoadConfig loads configuration files by package viper.
// configPath is optional: if provided, it will be used as the config file search path.
func LoadConfig(configPrefix, configName string, configPath ...string) (*Config, error) {
	viperConfig := viper.New()

	// for environment variables
	viperConfig.SetEnvPrefix(configPrefix)
	viperConfig.AutomaticEnv()
	replacer := strings.NewReplacer(".", "_")
	viperConfig.SetEnvKeyReplacer(replacer)
	viperConfig.SetConfigName(configName)
	if len(configPath) > 0 && configPath[0] != "" {
		viperConfig.AddConfigPath(configPath[0])
	}
	viperConfig.AddConfigPath("./")
	err := viperConfig.ReadInConfig()
	if err != nil {
		return nil, err
	}

	privKeyEDAsString := viperConfig.GetString("privkeyed")
	privKeyED, err := hex.DecodeString(privKeyEDAsString)
	if err != nil {
		return nil, err
	}

	tsPubKeyAsString := viperConfig.GetString("tspubkey")
	tsPubKeyAsBytes, err := hex.DecodeString(tsPubKeyAsString)
	if err != nil {
		return nil, err
	}
	tsPubKey, err := sign.DecodeTSPublicKey(tsPubKeyAsBytes)
	if err != nil {
		return nil, err
	}

	tsShareAsString := viperConfig.GetString("tsshare")
	tsShareAsBytes, err := hex.DecodeString(tsShareAsString)
	if err != nil {
		return nil, err
	}
	tsShareKey, err := sign.DecodeTSPartialKey(tsShareAsBytes)
	if err != nil {
		return nil, err
	}

	conf := &Config{
		Name:                    viperConfig.GetString("name"),
		MaxPool:                 viperConfig.GetInt("max_pool"),
		PrivateKey:              privKeyED,
		TsPublicKey:             tsPubKey,
		TsPrivateKey:            tsShareKey,
		LogLevel:                viperConfig.GetInt("log_level"),
		IsFaulty:                viperConfig.GetBool("is_faulty"),
		FaultyNumber:            viperConfig.GetInt("faulty_number"),
		FaultyNodes:             viperConfig.GetIntSlice("faulty_nodes"),
		BatchSize:               viperConfig.GetInt("batch_size"),
		Round:                   viperConfig.GetInt("round"),
		Protocol:                viperConfig.GetString("protocol"),
		UseThresholdCrypto:      viperConfig.GetBool("use_threshold_crypto"),
		TxSize:                  viperConfig.GetInt("tx_size"),
		OctopusRootOnlyBestCase: viperConfig.GetBool("octopus_root_only_best_case"),
		AleaQueueSize:           viperConfig.GetInt("alea_queue_size"),
	}

	// Default to true if not specified
	if !viperConfig.IsSet("use_threshold_crypto") {
		conf.UseThresholdCrypto = true
	}

	// Default to 200 if not specified
	if !viperConfig.IsSet("tx_size") {
		conf.TxSize = 200
	}
	if conf.AleaQueueSize <= 0 {
		conf.AleaQueueSize = 1
	}

	conf.AbaRowThreshold, conf.ProducerSpace, conf.OctopusLookahead, err = ReadProducerWindow(viperConfig)
	if err != nil {
		return nil, err
	}
	conf.OctopusZeroDelayMS, conf.OctopusRootZeroDelayMS, err = ReadOctopusDelays(viperConfig)
	if err != nil {
		return nil, err
	}

	peersP2PPortMapString := viperConfig.GetStringMap("peers_p2p_port")
	peersIPsMapString := viperConfig.GetStringMap("cluster_ips")
	peersIndexMapString := viperConfig.GetStringMap("cluster_index")
	pubKeyMapString := viperConfig.GetStringMap("cluster_pubkeyed")
	pubKeyMap := make(map[string]ed25519.PublicKey, len(pubKeyMapString))
	clusterIndex := make(map[string]int, len(pubKeyMapString))
	clusterAddr := make(map[string]string, len(pubKeyMapString))
	clusterPort := make(map[string]int, len(pubKeyMapString))
	clusterAddrWithPorts := make(map[string]uint8, len(pubKeyMapString))
	var i uint8 = 0
	for name, pkAsInterface := range pubKeyMapString {
		clusterPort[name] = peersP2PPortMapString[name].(int)
		clusterAddr[name] = peersIPsMapString[name].(string)
		clusterIndex[name] = peersIndexMapString[name].(int)
		if pkAsString, ok := pkAsInterface.(string); ok {
			pubKey, err := hex.DecodeString(pkAsString)
			if err != nil {
				return nil, err
			}
			pubKeyMap[name] = pubKey
		} else {
			return nil, errors.New("public key in the config file cannot be decoded correctly")
		}
		addrWithPort := peersIPsMapString[name].(string) + ":" + strconv.Itoa(peersP2PPortMapString[name].(int))
		idStr := name[4:]
		var id int
		if id, err = strconv.Atoi(idStr); err != nil {
			panic(err)
		}
		clusterAddrWithPorts[addrWithPort] = uint8(id)
		i++
	}

	conf.PublicKeyMap = pubKeyMap
	conf.ClusterIndex = clusterIndex
	conf.ClusterPort = clusterPort
	conf.ClusterAddr = clusterAddr
	conf.ClusterAddrWithPorts = clusterAddrWithPorts
	return conf, nil
}
