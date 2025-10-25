package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/scottocs/octopus/config"
	"github.com/scottocs/octopus/wahoo"
)

var conf *config.Config
var err error

func init() {
	conf, err = config.LoadConfig("", "config")
	if err != nil {
		panic(err)
	}
}

func main() {
	if conf.Protocol == "wahoo" {
		startWahoo()
	} else {
		panic(errors.New("the protocol is unknown or not available in this build"))
	}
}
func startWahoo() {
	node := wahoo.NewNode(conf)
	if err = node.StartP2PListen(); err != nil {
		panic(err)
	}
	// wait for each node to start
	time.Sleep(time.Second * 15)
	if err = node.EstablishP2PConns(); err != nil {
		panic(err)
	}
	node.InitPB(conf)
	fmt.Println("node starts the Wahoo!")
	go node.RunLoop()
	go node.HandleMsgLoop()
	node.PBOutputBlockLoop()
}
