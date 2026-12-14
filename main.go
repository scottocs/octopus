package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/scottocs/octopus/aleabft"
	"github.com/scottocs/octopus/common/base"
	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/dumbong"
	"github.com/scottocs/octopus/fin"
	"github.com/scottocs/octopus/octopus"
)

var waitTime = 10 * time.Second
var shutdownGraceTime = 10 * time.Second
var maxRunTime time.Duration

func main() {
	configFile := flag.String("config", "config.yaml", "path to the node configuration file")
	statsDir := flag.String("stats-dir", "./stats", "directory for statistics output files")
	waitSeconds := flag.Int("wait-seconds", 10, "seconds to wait before and after establishing peer connections")
	shutdownGraceSeconds := flag.Int("shutdown-grace-seconds", 10, "seconds to keep protocol networking alive after local completion")
	maxRunSeconds := flag.Int("max-run-seconds", 0, "export current statistics and exit after this many seconds; 0 disables the timer")
	flag.Parse()
	waitTime = time.Duration(*waitSeconds) * time.Second
	shutdownGraceTime = time.Duration(*shutdownGraceSeconds) * time.Second
	maxRunTime = time.Duration(*maxRunSeconds) * time.Second

	// Derive config name and path from the config file path
	dir := filepath.Dir(*configFile)
	fileBase := filepath.Base(*configFile)
	name := strings.TrimSuffix(fileBase, filepath.Ext(fileBase))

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
	case "dumbong", "tockowl":
		runDumboNG(conf, *statsDir)
	case "aleabft":
		runAleaBFT(conf, *statsDir)
	case "fin":
		runNewProtocol(conf, *statsDir, fin.NewNode(conf))
	default:
		fmt.Fprintf(os.Stderr, "unknown protocol: %s (supported: octopus, dumbong, tockowl, aleabft, fin)\n", conf.Protocol)
		os.Exit(1)
	}
}

type benchmarkProtocol interface {
	StartP2PListen() error
	EstablishP2PConns() error
	Start()
	StatisticsFinish() chan bool
	Stats() *base.Statistics
	ExportDetails(string) error
	CompletionBarrier() <-chan struct{}
}

func runNewProtocol(conf *config.Config, statsDir string, node benchmarkProtocol) {
	if conf.IsFaulty {
		sleepForever()
	}
	exporter := newStatsExporter(node.Stats, conf.BatchSize, conf.Name, statsDir)
	exporter.schedule(maxRunTime)
	if err := node.StartP2PListen(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	time.Sleep(waitTime)
	go node.EstablishP2PConns()
	time.Sleep(waitTime)
	fmt.Printf("Starting %s protocol...\n", conf.Protocol)
	node.Start()
	<-node.StatisticsFinish()
	// Finished replicas must still vote, recover blocks and align heights until
	// all measured peers finish; local completion is not protocol termination.
	<-node.CompletionBarrier()
	if err := node.ExportDetails(statsDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	exporter.export("protocol completed")
	fmt.Printf("%s protocol completed.\n", conf.Protocol)
	time.Sleep(shutdownGraceTime)
}

func runOctopus(conf *config.Config, statsDir string) {
	node := octopus.NewNode(conf, uint64(conf.ProducerSpace))
	node.SetAbaRowThreshold(conf.AbaRowThreshold)
	if conf.OctopusRootOnlyBestCase {
		fmt.Println("Octopus root-only best-case mode enabled")
	}
	exporter := newStatsExporter(func() *base.Statistics { return node.Stats() }, conf.BatchSize, conf.Name, statsDir)

	if conf.IsFaulty {
		fmt.Printf("%s is configured as faulty, doing nothing\n", conf.Name)
		sleepForever()
	}
	exporter.schedule(maxRunTime)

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

	exporter.export("protocol completed")
	if err := node.ExportDetails(statsDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Octopus protocol completed.")
	time.Sleep(shutdownGraceTime) // keep serving lagging nodes before exiting
}

func runDumboNG(conf *config.Config, statsDir string) {
	node := dumbong.NewNode(conf)
	defer node.Stop()
	exporter := newStatsExporter(func() *base.Statistics { return node.Stats() }, conf.BatchSize, conf.Name, statsDir)

	if conf.IsFaulty {
		fmt.Printf("%s is configured as faulty, doing nothing\n", conf.Name)
		sleepForever()
	}
	exporter.schedule(maxRunTime)

	if err := node.StartP2PListen(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to start P2P listener: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Waiting for peer connections...")
	time.Sleep(waitTime)
	go node.EstablishP2PConns()
	time.Sleep(waitTime)

	fmt.Printf("Starting %s protocol...\n", conf.Protocol)
	node.Start() // Start() blocks until local measured delivery
	<-node.StatisticsFinish()
	<-node.CompletionBarrier()
	if err := node.ExportDetails(statsDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	exporter.export("protocol completed")
	fmt.Printf("%s protocol completed.\n", conf.Protocol)
	time.Sleep(shutdownGraceTime) // keep serving lagging nodes before exiting
}

func runAleaBFT(conf *config.Config, statsDir string) {
	node := aleabft.NewNode(conf)
	exporter := newStatsExporter(func() *base.Statistics { return node.Stats() }, conf.BatchSize, conf.Name, statsDir)

	if conf.IsFaulty {
		fmt.Printf("%s is configured as faulty, doing nothing\n", conf.Name)
		sleepForever()
	}
	exporter.schedule(maxRunTime)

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

	if err := node.ExportDetails(statsDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	exporter.export("protocol completed")
	fmt.Println("Alea-BFT protocol completed.")
	time.Sleep(shutdownGraceTime)
}

func sleepForever() {
	for {
		time.Sleep(time.Hour)
	}
}

type statsExporter struct {
	once     sync.Once
	stats    func() *base.Statistics
	batch    int
	nodeName string
	statsDir string
}

func newStatsExporter(stats func() *base.Statistics, batchSize int, nodeName string, statsDir string) *statsExporter {
	return &statsExporter{
		stats:    stats,
		batch:    batchSize,
		nodeName: nodeName,
		statsDir: statsDir,
	}
}

func (e *statsExporter) schedule(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	go func() {
		time.Sleep(timeout)
		e.export(fmt.Sprintf("max run time reached after %s", timeout))
		os.Exit(0)
	}()
}

func (e *statsExporter) export(reason string) {
	e.once.Do(func() {
		if reason != "" {
			fmt.Printf("Exporting statistics: %s\n", reason)
		}
		exportStats(e.stats(), e.batch, e.nodeName, e.statsDir)
	})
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
