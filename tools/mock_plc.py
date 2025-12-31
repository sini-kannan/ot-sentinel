import socket
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger("MockPLC")

def start_mock_modbus(host='127.0.0.1', port=502):
    """
    Starts a simple Modbus/TCP server that responds to 'Read Device ID' probes.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            s.listen()
            logger.info(f"Mock PLC (Modbus/TCP) started on {host}:{port}")
        except PermissionError:
            logger.error(f"Permission denied to bind to port {port}. Try running with elevated privileges or use a different port.")
            return

        while True:
            conn, addr = s.accept()
            with conn:
                logger.info(f"Connection received from {addr}")
                data = conn.recv(1024)
                if not data:
                    continue

                # Check for 'Read Device Identification' (Function Code 43/0x2B, MEI 14/0x0E)
                # Packet: [MBAP Header (7 bytes)] [Function Code (1 byte)] [MEI Type (1 byte)] ...
                if len(data) >= 8 and data[7] == 0x2B:
                    logger.info("Received Read Device Identification probe")
                    
                    # Construct a basic response
                    # Header: Transaction ID (2), Protocol (2), Length (2), Unit (1)
                    # Data: Func Code (1), MEI (1), ...
                    header = data[:4] + b'\x00\x15\x01' # Len 21, Unit 1
                    body = b'\x2B\x0E\x01\x81\x00\x00\x03' # Basic response header
                    
                    # Objects: 
                    # ID 0 (Vendor): "Schneider Electric"
                    # ID 1 (Product Code): "Modicon M221"
                    # ID 2 (Revision): "V1.0.0"
                    obj0 = b'\x00\x12Schneider Electric'
                    obj1 = b'\x01\x0Modicon M221'
                    
                    response = header + body + obj0 + obj1
                    conn.sendall(response)
                    logger.info("Sent device identification response")

if __name__ == "__main__":
    start_mock_modbus()
