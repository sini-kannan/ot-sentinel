package scanner

import (
	"context"
	"fmt"
	"net"
	"ot-vuln-scanner/scanner/pkg/protocol"
	"sync"
	"time"
)

// Engine manages concurrent scanning of industrial networks
type Engine struct {
	Scanners   []protocol.Scanner
	MaxWorkers int
	Timeout    time.Duration
}

// NewEngine initializes the engine with default parameters
func NewEngine(workers int) *Engine {
	return &Engine{
		Scanners: []protocol.Scanner{
			&protocol.ModbusScanner{},
		},
		MaxWorkers: workers,
		Timeout:    10 * time.Second,
	}
}

// ScanResults contains the outcome of a scan operation
type ScanResults struct {
	Devices []protocol.Device `json:"devices"`
	Errors  []string          `json:"errors"`
}

// Run executes a scan over a list of IPs
func (e *Engine) Run(ctx context.Context, targets []string) *ScanResults {
	results := &ScanResults{
		Devices: []protocol.Device{},
		Errors:  []string{},
	}

	targetChan := make(chan string, len(targets))
	resChan := make(chan interface{}, len(targets))
	var wg sync.WaitGroup

	// Worker Pool
	for i := 0; i < e.MaxWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range targetChan {
				e.probeTarget(ctx, target, resChan)
			}
		}()
	}

	// Dispatch targets
	for _, t := range targets {
		targetChan <- t
	}
	close(targetChan)

	// Result collector
	go func() {
		wg.Wait()
		close(resChan)
	}()

	for res := range resChan {
		switch r := res.(type) {
		case protocol.Device:
			results.Devices = append(results.Devices, r)
		case error:
			results.Errors = append(results.Errors, r.Error())
		}
	}

	return results
}

func (e *Engine) probeTarget(ctx context.Context, ip string, out chan<- interface{}) {
	for _, s := range e.Scanners {
		target := fmt.Sprintf("%s:%d", ip, s.DefaultPort())
		
		// Simple TCP check before deep probe to save time
		conn, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
		if err != nil {
			continue
		}
		conn.Close()

		device, err := s.Probe(ctx, target)
		if err != nil {
			out <- fmt.Errorf("probe failed for %s: %v", target, err)
			continue
		}
		if device != nil {
			out <- *device
		}
	}
}
