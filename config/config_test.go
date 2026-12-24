package config

import (
	"encoding/hex"
	"fmt"
	"octopus/sign"
	"testing"

	"github.com/spf13/viper"
)

func TestConfigRead(t *testing.T) {
	// Generate the fixture's threshold keys with the configured suite.
	shares, pub := sign.GenTSKeys(3, 4)
	key, err := sign.EncodeTSPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	share, err := sign.EncodeTSPartialKey(shares[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OCTOPUS_TEST_TSPUBKEY", hex.EncodeToString(key))
	t.Setenv("OCTOPUS_TEST_TSSHARE", hex.EncodeToString(share))
	config, err := LoadConfig("octopus_test", "config_test")
	if err != nil {
		t.Fatal(err)
	}

	if !config.TsPublicKey.Equal(pub) || !config.TsPublicKey.Check(config.TsPrivateKey) {
		t.Fatal("loaded threshold key or share mismatch")
	}
	fmt.Println("name:", config.Name)
	fmt.Println("clusterIndex:", config.ClusterIndex)
	fmt.Println("clusterPort:", config.ClusterPort)
	fmt.Println("clusterAddr:", config.ClusterAddr)
	fmt.Println("clusterAddrWithPorts:", config.ClusterAddrWithPorts)
	fmt.Println("max_pool:", config.MaxPool)
	fmt.Println("log_level:", config.LogLevel)
	fmt.Println("is_faulty:", config.IsFaulty)
	fmt.Println("batch_size:", config.BatchSize)
	fmt.Println("round:", config.Round)
	fmt.Println("protocol:", config.Protocol)
	if config.AleaQueueSize != 1 {
		t.Fatalf("alea_queue_size = %d, want default 1", config.AleaQueueSize)
	}
	t.Run("Octopus root delay override", func(t *testing.T) {
		t.Setenv("OCTOPUS_TEST_PROTOCOL", "octopus")
		t.Setenv("OCTOPUS_TEST_OCTOPUS_ZERO_DELAY_MS", "30")
		t.Setenv("OCTOPUS_TEST_OCTOPUS_ROOT_ZERO_DELAY_MS", "40")
		c, err := LoadConfig("octopus_test", "config_test")
		if err != nil {
			t.Fatal(err)
		}
		if c.OctopusZeroDelayMS == nil || *c.OctopusZeroDelayMS != 30 || c.OctopusRootZeroDelayMS == nil || *c.OctopusRootZeroDelayMS != 40 {
			t.Fatal("expected independent Octopus input delays")
		}
		t.Setenv("OCTOPUS_TEST_OCTOPUS_ROOT_ZERO_DELAY_MS", "-1")
		if _, err := LoadConfig("octopus_test", "config_test"); err == nil {
			t.Fatal("negative root input delay accepted")
		}
	})
}

func TestOctopusDelayOverrides(t *testing.T) {
	for _, key := range []string{"octopus_zero_delay_ms", "octopus_root_zero_delay_ms"} {
		v := viper.New()
		v.Set("protocol", "octopus")
		for _, ms := range []int{-1, 0, 25, 26, 40} {
			v.Set(key, ms)
			delay, root, err := ReadOctopusDelays(v)
			if ms < 0 {
				if err == nil {
					t.Fatalf("accepted %s=%d", key, ms)
				}
				continue
			}
			if key == "octopus_root_zero_delay_ms" {
				delay, root = root, delay
			}
			if err != nil || delay == nil || *delay != ms || root != nil {
				t.Fatalf("failed to preserve %s=%d with the other setting omitted: %v", key, ms, err)
			}
		}
	}
}

func TestProducerWindow(t *testing.T) {
	for _, tc := range []struct {
		name                string
		protocol            string
		width, space, ahead int
		want                [3]int
	}{
		{"defaults", "octopus", 0, 0, 0, [3]int{2, 4, 1}},
		{"minimum", "octopus", 2, 3, 0, [3]int{2, 3, 1}},
		{"missing lookahead does not bypass check", "octopus", 2, 2, 0, [3]int{}},
		{"wider batch", "octopus", 4, 0, 0, [3]int{4, 5, 1}},
		{"ablation", "octopus", 2, 4, 2, [3]int{2, 4, 2}},
		{"insufficient space", "octopus", 2, 3, 2, [3]int{}},
		{"excess lookahead", "octopus", 2, 5, 3, [3]int{}},
		{"other protocol", "fin", 2, 2, 2, [3]int{2, 2, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := viper.New()
			v.Set("protocol", tc.protocol)
			for key, value := range map[string]int{"aba_row_threshold": tc.width, "producer_space": tc.space, "octopus_lookahead": tc.ahead} {
				if value != 0 {
					v.Set(key, value)
				}
			}
			w, s, a, err := ReadProducerWindow(v)
			if (err != nil) != (tc.want == [3]int{}) || [3]int{w, s, a} != tc.want {
				t.Fatalf("got (%d, %d, %d), err=%v, want %v", w, s, a, err, tc.want)
			}
		})
	}
}
