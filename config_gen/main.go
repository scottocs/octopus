/*
Package main in the directory config_gen implements a tool to read configuration from a template,
and generate customized configuration files for each node.
The generated configuration file particularly contains the public/private keys for TS and ED25519.
*/
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/scottocs/octopus/common/quorum"
	"github.com/scottocs/octopus/sign"
	"github.com/spf13/viper"
)

func judgeWhetherInSlice(i int, b []int) bool {
	for _, v := range b {
		if i == v {
			return true
		}
	}
	return false
}

func resolveFaultyNodes(nodeNum int, faultyNum int, configured []int) ([]int, error) {
	if faultyNum < 0 || faultyNum > nodeNum {
		return nil, fmt.Errorf("faulty_number must be between 0 and %d", nodeNum)
	}
	if len(configured) == 0 && faultyNum > 0 {
		configured = make([]int, faultyNum)
		for i := range configured {
			configured[i] = i
		}
	}
	if len(configured) != faultyNum {
		return nil, fmt.Errorf("faulty_nodes length %d does not match faulty_number %d", len(configured), faultyNum)
	}
	seen := make(map[int]bool, len(configured))
	for _, node := range configured {
		if node < 0 || node >= nodeNum {
			return nil, fmt.Errorf("faulty node index %d is outside [0,%d)", node, nodeNum)
		}
		if seen[node] {
			return nil, fmt.Errorf("faulty node index %d is duplicated", node)
		}
		seen[node] = true
	}
	resolved := append([]int(nil), configured...)
	sort.Ints(resolved)
	return resolved, nil
}

func main() {

	templatePath := flag.String("template", "", "path to the config template file (without extension)")
	outputDir := flag.String("output-dir", "", "directory to write generated config files")
	flag.Parse()

	viperRead := viper.New()
	// for environment variables
	viperRead.SetEnvPrefix("")
	viperRead.AutomaticEnv()
	replacer := strings.NewReplacer(".", "_")
	viperRead.SetEnvKeyReplacer(replacer)
	if *templatePath != "" {
		viperRead.SetConfigFile(*templatePath)
	} else {
		viperRead.SetConfigName("config_template")
		viperRead.AddConfigPath("./")
	}
	err := viperRead.ReadInConfig()
	if err != nil {
		panic(err)
	}

	// Determine output directory
	outDir := "."
	if *outputDir != "" {
		outDir = *outputDir
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			panic(fmt.Sprintf("failed to create output directory: %v", err))
		}
	}

	leaderCount := 1  // the number of nodes in first machine
	ProcessCount := 1 // the number of nodes in other machines

	// deal with index as a string map
	IndexMapInterface := viperRead.GetStringMap("index")
	clusterIndex := make(map[string]int)
	for name, index := range IndexMapInterface {
		if indexAsInt, ok := index.(int); ok {
			clusterIndex[name] = indexAsInt
		} else {
			panic("index in the config file cannot be decoded correctly")
		}
	}

	// deal with cluster as a string map
	ClusterMapInterface := viperRead.GetStringMap("IPs")
	clusterMapInterface := make(map[string]string)
	for name, addr := range ClusterMapInterface {
		rs := []rune(name)
		ipIndex, _ := strconv.Atoi(string(rs[4:]))
		if addrAsString, ok := addr.(string); ok {
			for j := 0; j < ProcessCount; j++ {
				if ipIndex == 0 {
					for k := 0; k < leaderCount; k++ {
						suScript := strconv.Itoa(k)
						clusterMapInterface["node"+suScript] = addrAsString
					}
					break
				}
				suScript := strconv.Itoa((ipIndex-1)*ProcessCount + j + leaderCount)
				clusterMapInterface["node"+suScript] = addrAsString
			}
		} else {
			panic("cluster in the config file cannot be decoded correctly")
		}
	}
	nodeNumber := len(ClusterMapInterface)
	clusterMapString := make(map[string]string, nodeNumber)
	clusterName := make([]string, nodeNumber)
	i := 0
	for name, addr := range ClusterMapInterface {
		if addrAsString, ok := addr.(string); ok {
			clusterMapString[name] = addrAsString
			clusterName[i] = name
			i++
		} else {
			panic("cluster in the config file cannot be decoded correctly")
		}
	}
	sort.Strings(clusterName)

	// deal with p2p_listen_port as a string map
	P2pPortMapInterface := viperRead.GetStringMap("peers_p2p_port")
	if nodeNumber != len(P2pPortMapInterface) {
		panic("p2p_listen_port does not match with cluster")
	}
	p2pPortMapInterface := make(map[string]int)
	mapNameToP2PPort := make(map[string]int, nodeNumber)
	for name := range clusterMapString {
		portAsInterface, ok := P2pPortMapInterface[name]
		if !ok {
			panic("p2p_listen_port does not match with cluster")
		}
		if portAsInt, ok := portAsInterface.(int); ok {
			mapNameToP2PPort[name] = portAsInt
			rs := []rune(name)
			ipIndex, _ := strconv.Atoi(string(rs[4:]))
			for j := 0; j < ProcessCount; j++ {
				if ipIndex == 0 {
					for k := 0; k < leaderCount; k++ {
						subScript := strconv.Itoa(k)
						p2pPortMapInterface["node"+subScript] = portAsInt + k*10
					}
					break
				}
				subScript := strconv.Itoa((ipIndex-1)*ProcessCount + j + leaderCount)
				p2pPortMapInterface["node"+subScript] = portAsInt + j*10
			}
		} else {
			panic("p2p_listen_port contains a non-int value")
		}
	}
	// deal with rpc_listen_port as a string map
	rpcPortMapInterface := make(map[string]int)
	for name, port := range p2pPortMapInterface {
		rpcPortMapInterface[name] = port - 2000
	}

	// create the ED25519 keys
	privKeysED25519 := make(map[string]string)
	pubKeysED25519 := make(map[string]string)
	var privKeyED, pubKeyED []byte
	for i := 0; i < nodeNumber; i++ {
		if i == 0 {
			for k := 0; k < leaderCount; k++ {
				privKeyED, pubKeyED = sign.GenED25519Keys()
				subScript := strconv.Itoa(k)
				pubKeysED25519["node"+subScript] = hex.EncodeToString(pubKeyED)
				privKeysED25519["node"+subScript] = hex.EncodeToString(privKeyED)
			}
			continue
		}
		for j := 0; j < ProcessCount; j++ {
			privKeyED, pubKeyED = sign.GenED25519Keys()
			subScript := strconv.Itoa((i-1)*ProcessCount + j + leaderCount)
			pubKeysED25519["node"+subScript] = hex.EncodeToString(pubKeyED)
			privKeysED25519["node"+subScript] = hex.EncodeToString(privKeyED)
		}
	}

	// create the threshold signature keys
	TotalNodeNum := (nodeNumber-1)*ProcessCount + leaderCount
	// REVIEW - threshold signature quorum number
	numT := quorum.Size(TotalNodeNum)
	shares, pubPoly := sign.GenTSKeys(numT, TotalNodeNum)

	// load simple parameter
	maxPool := viperRead.GetInt("max_pool")
	batchSize := viperRead.GetInt("batch_size")
	logLevel := viperRead.GetInt("log_level")
	round := viperRead.GetInt("round")
	protocol := viperRead.GetString("protocol")
	faultyNum := viperRead.GetInt("faulty_number")
	configuredFaultyNodes := viperRead.GetIntSlice("faulty_nodes")
	useThresholdCrypto := viperRead.GetBool("use_threshold_crypto")
	txSize := viperRead.GetInt("tx_size")
	if txSize == 0 {
		txSize = 200 // default value
	}
	abaRowThreshold := viperRead.GetInt("aba_row_threshold")
	if abaRowThreshold <= 0 {
		abaRowThreshold = 1
	}
	producerSpace := viperRead.GetInt("producer_space")
	if producerSpace <= 0 {
		producerSpace = abaRowThreshold + 50
	}
	octopusRootOnlyBestCase := viperRead.GetBool("octopus_root_only_best_case")
	aleaQueueSize := viperRead.GetInt("alea_queue_size")
	if aleaQueueSize <= 0 {
		aleaQueueSize = 1
	}
	mvbaDecisionTimeoutSeconds := viperRead.GetInt("mvba_decision_timeout_seconds")
	faultyNode, err := resolveFaultyNodes(TotalNodeNum, faultyNum, configuredFaultyNodes)
	if err != nil {
		panic(err)
	}
	fmt.Println("FaultyNodes:", faultyNode)

	// write to configure files
	for _, name := range clusterName {
		viperWrite := viper.New()
		var loopCount int
		rs := []rune(name)
		ipIndex, err := strconv.Atoi(string(rs[4:]))
		if err != nil {
			panic("get replicaId failed")
		}
		if ipIndex == 0 {
			loopCount = leaderCount
		} else {
			loopCount = ProcessCount
		}
		for j := 0; j < loopCount; j++ {
			index := strconv.Itoa(j)
			var replicaId int
			if ipIndex == 0 {
				replicaId = j
			} else {
				replicaId = (ipIndex-1)*ProcessCount + j + leaderCount
			}
			viperWrite.SetConfigFile(filepath.Join(outDir, fmt.Sprintf("%s_%s.yaml", name, index)))
			shareAsBytes, err := sign.EncodeTSPartialKey(shares[replicaId])
			if err != nil {
				panic("fail encode the share")
			}
			tsPubKeyAsBytes, err := sign.EncodeTSPublicKey(pubPoly)
			if err != nil {
				panic("fail encode the TSPublicKey")
			}

			viperWrite.Set("name", "node"+strconv.Itoa(replicaId))
			//viperWrite.Set("address", clusterMapString[name])
			//viperWrite.Set("p2p_listen_port", mapNameToP2PPort[name]+j*10)
			viperWrite.Set("peers_p2p_port", p2pPortMapInterface)
			viperWrite.Set("peers_rpc_port", rpcPortMapInterface)
			viperWrite.Set("max_pool", maxPool)
			viperWrite.Set("batch_size", batchSize)
			viperWrite.Set("PrivKeyED", privKeysED25519["node"+strconv.Itoa(replicaId)])
			viperWrite.Set("cluster_pubkeyed", pubKeysED25519)
			viperWrite.Set("use_threshold_crypto", useThresholdCrypto)
			viperWrite.Set("TSShare", hex.EncodeToString(shareAsBytes))
			viperWrite.Set("TSPubKey", hex.EncodeToString(tsPubKeyAsBytes))
			viperWrite.Set("log_level", logLevel)
			viperWrite.Set("cluster_ips", clusterMapInterface)
			viperWrite.Set("cluster_index", clusterIndex)
			viperWrite.Set("round", round)
			viperWrite.Set("protocol", protocol)
			viperWrite.Set("tx_size", txSize)
			viperWrite.Set("aba_row_threshold", abaRowThreshold)
			viperWrite.Set("producer_space", producerSpace)
			viperWrite.Set("octopus_root_only_best_case", octopusRootOnlyBestCase)
			viperWrite.Set("alea_queue_size", aleaQueueSize)
			viperWrite.Set("faulty_number", faultyNum)
			viperWrite.Set("faulty_nodes", faultyNode)
			if mvbaDecisionTimeoutSeconds > 0 {
				viperWrite.Set("mvba_decision_timeout_seconds", mvbaDecisionTimeoutSeconds)
			}

			if judgeWhetherInSlice(replicaId, faultyNode) {
				viperWrite.Set("is_faulty", 1)
			} else {
				viperWrite.Set("is_faulty", 0)
			}
			_ = viperWrite.WriteConfig()
		}
	}
}
