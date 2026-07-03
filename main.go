package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/scottocs/octopus/aleabft"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/dumbong"
	"github.com/scottocs/octopus/octopus"
	"github.com/scottocs/octopus/sdumbo"
)

var waitTime = 10 * time.Second

func main() {
	configFile := flag.String("config", "config.yaml", "path to the node configuration file")
	statsDir := flag.String("stats-dir", "./stats", "directory for statistics output files")
	flag.Parse()

	// Derive config name and path from the config file path
	dir := filepath.Dir(*configFile)
	base := filepath.Base(*configFile)
	name := strings.TrimSuffix(base, filepath.Ext(base))

	conf, err := config.LoadConfig("", name, dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config from %s: %v\n", *configFile, err)
		os.Exit(1)
	}

	// Ensure stats directory exists
	if err := os.MkdirAll(*statsDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "failed to create stats directory %s: %v\n", *statsDir, err)
		os.Exit(1)
	}

	protocol := strings.ToLower(conf.Protocol)
	fmt.Printf("Starting %s protocol as %s (index=%d, nodes=%d, rounds=%d, batch=%d, txSize=%d)\n",
		protocol, conf.Name, conf.ClusterIndex[conf.Name], len(conf.ClusterAddr), conf.Round, conf.BatchSize, conf.TxSize)

	switch protocol {
	case "octopus":
		runOctopus(conf, *statsDir)
	case "sdumbo":
		runSDumbo(conf, *statsDir)
	case "dumbong":
		runDumboNG(conf, *statsDir)
	case "aleabft":
		runAleaBFT(conf, *statsDir)
	default:
		fmt.Fprintf(os.Stderr, "unknown protocol: %s (supported: octopus, sdumbo, dumbong, aleabft)\n", conf.Protocol)
		os.Exit(1)
	}
}

func runOctopus(conf *config.Config, statsDir string) {
	node := octopus.NewNode(conf, uint64(conf.ProducerSpace))
	node.SetAbaRowThreshold(conf.AbaRowThreshold)

	if conf.IsFaulty {
		fmt.Printf("%s is configured as faulty, doing nothing\n", conf.Name)
		select {} // block forever
	}

	if err := node.StartP2PListen(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to start P2P listener: %v\n", err)
		os.Exit(1)
	}

	// Pre-create pendingBlocks sub-maps
	for k := uint64(1); k <= uint64(conf.Round); k++ {
		node.EnsurePendingBlocksMap(k)
	}

	fmt.Println("Waiting for peer connections...")
	time.Sleep(waitTime)
	go node.EstablishP2PConns()
	time.Sleep(waitTime)

	fmt.Println("Starting octopus protocol...")
	go node.HandleMsgLoop()
	go node.RunLoop()
	<-node.StatisticsFinish()

	exportStats(node.Stats(), conf.BatchSize, conf.Name, statsDir)
	fmt.Println("Octopus protocol completed.")
	time.Sleep(waitTime) // wait for other nodes to finish before exiting
}

func runSDumbo(conf *config.Config, statsDir string) {
	node := sdumbo.NewNode(conf)

	if conf.IsFaulty {
		fmt.Printf("%s is configured as faulty, doing nothing\n", conf.Name)
		select {}
	}

	if err := node.StartP2PListen(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to start P2P listener: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Waiting for peer connections...")
	time.Sleep(waitTime)
	go node.EstablishP2PConns()
	time.Sleep(waitTime)

	fmt.Println("Starting sDumbo protocol...")
	go node.HandleMsgLoop()
	go node.RunLoop()
	<-node.StatisticsFinish()

	exportStats(node.Stats(), conf.BatchSize, conf.Name, statsDir)
	fmt.Println("sDumbo protocol completed.")
	time.Sleep(waitTime) // wait for other nodes to finish before exiting
}

func runDumboNG(conf *config.Config, statsDir string) {
	node := dumbong.NewNode(conf)

	if conf.IsFaulty {
		fmt.Printf("%s is configured as faulty, doing nothing\n", conf.Name)
		select {}
	}

	if err := node.StartP2PListen(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to start P2P listener: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Waiting for peer connections...")
	time.Sleep(waitTime)
	go node.EstablishP2PConns()
	time.Sleep(waitTime)

	fmt.Println("Starting Dumbo-NG protocol...")
	node.Start() // Start() blocks until completion
	<-node.StatisticsFinish()

	exportStats(node.Stats(), conf.BatchSize, conf.Name, statsDir)
	fmt.Println("Dumbo-NG protocol completed.")
	time.Sleep(waitTime) // wait for other nodes to finish before exiting
}

func runAleaBFT(conf *config.Config, statsDir string) {
	node := aleabft.NewNode(conf)

	if conf.IsFaulty {
		fmt.Printf("%s is configured as faulty, doing nothing\n", conf.Name)
		select {}
	}

	if err := node.StartP2PListen(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to start P2P listener: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Waiting for peer connections...")
	time.Sleep(waitTime)
	go node.EstablishP2PConns()
	time.Sleep(waitTime)

	fmt.Println("Starting Alea-BFT protocol...")
	node.Start() // blocks until initial run loop completes
	<-node.StatisticsFinish()

	exportStats(node.Stats(), conf.BatchSize, conf.Name, statsDir)
	fmt.Println("Alea-BFT protocol completed.")
	time.Sleep(waitTime)
}

func exportStats(stats *base.Statistics, batchSize int, nodeName string, statsDir string) {
	if stats == nil {
		return
	}
	csvFile := filepath.Join(statsDir, fmt.Sprintf("%s_data.csv", nodeName))
	logFile := filepath.Join(statsDir, fmt.Sprintf("%s_metrics.log", nodeName))
	if err := stats.ExportTimingDataToCSV(csvFile); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to export CSV: %v\n", err)
	}
	if err := stats.ExportMetricsToLog(logFile, batchSize); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to export metrics log: %v\n", err)
	}
	fmt.Printf("Statistics exported to %s and %s\n", csvFile, logFile)
}
