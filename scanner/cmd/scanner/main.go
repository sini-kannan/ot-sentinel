package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"ot-vuln-scanner/scanner/pkg/scanner"
	"strings"
	"time"
)

func main() {
	targets := flag.String("targets", "127.0.0.1", "Comma-separated list of target IPs or CIDR")
	workers := flag.Int("workers", 10, "Number of concurrent workers")
	output := flag.String("output", "scan_results.json", "Output file for scan results")
	flag.Parse()

	targetList := strings.Split(*targets, ",")
	
	engine := scanner.NewEngine(*workers)
	
	fmt.Printf("[*] Starting OT Vulnerability Scan on %d targets...\n", len(targetList))
	
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	results := engine.Run(ctx, targetList)

	file, err := os.Create(*output)
	if err != nil {
		log.Fatalf("Failed to create output file: %v", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		log.Fatalf("Failed to encode results: %v", err)
	}

	fmt.Printf("[+] Scan complete. Found %d devices. Results saved to %s\n", len(results.Devices), *output)
}
