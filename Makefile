# Makefile for OT Vulnerability Scanner

GO_SCANNER_DIR=scanner
PYTHON_MAIN=main.py
BIN_DIR=bin

.PHONY: all build clean install demo test

all: build install

build:
	@echo "Building Go Scanner..."
	@mkdir -p $(BIN_DIR)
	cd $(GO_SCANNER_DIR) && go build -o ../$(BIN_DIR)/ot-scanner ./cmd/scanner

install:
	@echo "Installing Python dependencies..."
	pip install -r requirements.txt

demo:
	@echo "Running Recruiter Demo..."
	python $(PYTHON_MAIN) --demo

mock-plc:
	@echo "Starting Mock PLC..."
	python tools/mock_plc.py

test:
	@echo "Running Tests..."
	pytest tests/

clean:
	rm -rf $(BIN_DIR)
	find . -type d -name "__pycache__" -exec rm -rf {} +
