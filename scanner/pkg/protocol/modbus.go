package protocol

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// ModbusScanner implements the Scanner interface for Modbus/TCP
type ModbusScanner struct{}

func (m *ModbusScanner) Name() string { return "Modbus/TCP" }
func (m *ModbusScanner) DefaultPort() int { return 502 }

// Probe attempts to identify a Modbus device by reading Basic ID (Function Code 43/14)
func (m *ModbusScanner) Probe(ctx context.Context, target string) (*Device, error) {
	conn, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Modbus ADU for "Read Device Identification" (Object ID 0, Stream ID 1)
	// Transaction ID: 0x0001, Protocol ID: 0x0000, Length: 0x0005, Unit ID: 0x01
	// Function Code: 0x2B (43), MEI Type: 0x0E (14), Read Dev ID: 0x01, Object ID: 0x00
	probe := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x2B, 0x0E, 0x01, 0x00}

	if _, err := conn.Write(probe); err != nil {
		return nil, err
	}

	response := make([]byte, 256)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(response)
	if err != nil {
		return nil, fmt.Errorf("modbus response error: %w", err)
	}

	if n < 8 || response[7] != 0x2B {
		return nil, fmt.Errorf("invalid modbus response or exception")
	}

	device := &Device{
		IP:        net.ParseIP(target),
		Protocol:  m.Name(),
		Timestamp: time.Now(),
		Metadata:  make(map[string]string),
	}

	// Basic parsing of Modbus ID objects (Vendor, Code, Revision)
	// Note: In a production tool, this would be much more robust
	m.parseIdentification(response[10:n], device)

	return device, nil
}

func (m *ModbusScanner) parseIdentification(data []byte, dev *Device) {
	if len(data) < 5 {
		return
	}
	// Simplified object parsing for demo purposes
	// Object ID 0: Vendor, 1: Product Code, 2: Revision
	if len(data) > 2 && data[0] == 0 {
		dev.Vendor = "Generic Modbus" // Placeholder
	}
}
