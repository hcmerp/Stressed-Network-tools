# Network Stress Testing Framework

**⚠️ EDUCATIONAL AND AUTHORIZED TESTING ONLY ⚠️**

## Overview

This is a Python-based network stress testing framework designed for **educational purposes and authorized security testing only**. It demonstrates various network stress testing techniques and helps validate infrastructure resilience in controlled environments.

### Key Features

- **Multiple Attack Vectors**: HTTP_FLOOD, TCP_SYN, UDP_FLOOD, ICMP_FLOOD
- **Configurable Parameters**: Threads, duration, packet size, rate limiting
- **Educational Components**: TCP handshake demonstration, protocol fingerprinting
- **Defense Analysis**: Rate limiting detection, firewall identification, load balancer detection
- **Safety Mechanisms**: Authorization prompts, rate limit caps, localhost targeting
- **Comprehensive Reporting**: JSON export, educational insights, defensive recommendations

## Architecture

### Core Classes

#### `StressTestConfig` (Dataclass)
Configuration object for stress test parameters:
- `target_ip`: Target IP address
- `target_port`: Target port number
- `attack_type`: Type of stress test to perform
- `thread_count`: Number of concurrent workers
- `duration_seconds`: Test duration
- `packet_size`: Size of packets in bytes
- `rate_limit_pps`: Maximum packets per second
- `source_ip_spoofing`: Enable IP spoofing (disabled for educational use)
- `user_agent_rotation`: Rotate HTTP user agents

#### `NetworkStressTester`
Main stress testing engine with methods for:
- HTTP flood testing
- TCP SYN flood generation (requires root)
- UDP flood testing
- ICMP flood testing (requires root)
- Progress monitoring and statistics
- Packet crafting (TCP SYN, ICMP)

#### `AdvancedStressTester`
Extended tester with educational features:
- DNS amplification demonstrations
- TCP three-way handshake visualization
- Target defense analysis (rate limiting, firewalls, load balancers)
- Protocol fingerprinting
- Network timing analysis

#### `StressTestReporter`
Report generation and export:
- Summary reports
- JSON export
- Educational insights
- Defensive recommendations

## Installation

### Prerequisites
- Python 3.7 or higher
- Root/administrator access (for TCP SYN and ICMP tests)

### Install Dependencies
```bash
pip install aiohttp
pip install dnspython  # Optional: for DNS amplification demo
```

## Usage

### Basic Usage

```bash
python ddos.py --target 127.0.0.1 --port 80 --type HTTP_FLOOD --threads 10 --duration 30 --educational
```

### Command-Line Arguments

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `--target` | Yes | - | Target IP address (use 127.0.0.1 for local testing) |
| `--port` | No | 80 | Target port number |
| `--type` | No | HTTP_FLOOD | Attack type: HTTP_FLOOD, TCP_SYN, UDP_FLOOD, ICMP_FLOOD |
| `--threads` | No | 10 | Number of concurrent threads (max 50) |
| `--duration` | No | 30 | Test duration in seconds |
| `--packet-size` | No | 1024 | Packet size in bytes |
| `--rate-limit` | No | 100 | Maximum packets per second (max 1000) |
| `--educational` | Yes | - | Confirm educational purpose (required) |

### Examples

#### HTTP Flood Test (Web Server)
```bash
python ddos.py --target 127.0.0.1 --port 8080 --type HTTP_FLOOD --threads 20 --duration 60 --rate-limit 200 --educational
```

#### TCP SYN Flood Test (Requires Root)
```bash
sudo python ddos.py --target 127.0.0.1 --port 80 --type TCP_SYN --threads 5 --duration 30 --educational
```

#### UDP Flood Test
```bash
python ddos.py --target 127.0.0.1 --port 53 --type UDP_FLOOD --threads 15 --duration 45 --educational
```

#### ICMP Flood Test (Requires Root)
```bash
sudo python ddos.py --target 127.0.0.1 --type ICMP_FLOOD --threads 10 --duration 30 --educational
```

## Safety Features

### Built-in Limitations
- **Rate Limit Cap**: Maximum 1000 packets per second
- **Thread Cap**: Maximum 50 concurrent threads
- **IP Spoofing Disabled**: Source IP spoofing disabled for educational use
- **Authorization Required**: Must confirm testing authorization for non-localhost targets
- **Legal Notice**: Prominent disclaimer before execution

### Environment Validation
The script automatically validates:
- Python version (3.7+ required)
- Required modules (asyncio, aiohttp, socket, etc.)
- Network interface availability
- Permissions (raw socket support)

## Educational Features

### 1. TCP Handshake Demonstration
Visualizes the three-way TCP handshake process:
- SYN sent
- SYN-ACK received
- ACK sent
- Connection established
- Timing measurements

### 2. Protocol Fingerprinting
Identifies network protocols by banner/signature:
- FTP (21), SSH (22), Telnet (23)
- SMTP (25), DNS (53)
- HTTP (80), HTTPS (443)
- POP3/IMAP variants

### 3. Target Defense Analysis
Analyzes defensive measures:
- **Rate Limiting Detection**: Sends rapid requests to detect throttling
- **Connection Limit Detection**: Tests maximum concurrent connections
- **Firewall Type Identification**: Analyzes response patterns to identify WAF/firewall
- **Load Balancer Detection**: Checks for multiple server signatures

### 4. DNS Amplification Demo
Demonstrates DNS amplification attack concepts:
- Shows how small queries generate large responses
- Calculates amplification factors
- Educational demonstration only (not actual attacks)

### 5. Network Timing Analysis
Analyzes network response patterns:
- Average/minimum/maximum response times
- Jitter calculation (standard deviation)
- Pattern analysis for congestion/load balancing

## Output Examples

### Progress Monitoring
```
[STATS] Elapsed: 15.3s | Packets: 1,523 | Rate: 99.5 pps | Bandwidth: 0.82 Mbps | Errors: 12
```

### Final Statistics
```
[FINAL STATS]
Total Runtime: 30.00 seconds
Total Packets: 3,000
Total Bytes: 3,072,000
Average PPS: 100.00
Average Bandwidth: 0.82 Mbps
Error Count: 25
Success Rate: 99.2%
```

### Educational Summary
```
EDUCATIONAL STRESS TEST SUMMARY
============================================================

Test Results:
  Packets Successfully Sent: 3,000
  Data Transferred: 2.93 MB
  Average Throughput: 100.0 packets/sec
  Average Bandwidth: 0.82 Mbps
  Error Rate: 0.8%

Educational Insights:
  - Target appears to handle stress well (99.2% success)
  - Consider testing with higher load or different attack vectors

Defensive Recommendations:
  - Implement rate limiting: Limit requests per IP per time window
  - Deploy DDoS protection: Use services like CloudFlare or AWS Shield
  - Connection throttling: Limit concurrent connections per source
  - Monitoring: Set up alerts for unusual traffic patterns
  - Redundancy: Use load balancers and multiple servers
```

## Attack Types Explained

### HTTP_FLOOD
Simulates HTTP GET/POST floods against web servers.
- Uses rotating user agents
- Respects HTTP protocols
- Suitable for web application testing

### TCP_SYN
Generates TCP SYN packets to consume server resources.
- Requires raw socket access (root)
- Demonstrates SYN flood concepts
- Tests TCP stack resilience

### UDP_FLOOD
Sends UDP packets to target port.
- Connectionless protocol
- Tests UDP service resilience
- Lower overhead than TCP

### ICMP_FLOOD
Sends ICMP echo requests (ping floods).
- Requires raw socket access (root)
- Tests ICMP handling
- Demonstrates ping flood concepts

## Legal and Ethical Considerations

### ⚠️ WARNING
- **Use ONLY on systems you own or have explicit written authorization to test**
- Unauthorized testing is **illegal** and may result in criminal prosecution
- This tool is for **educational purposes and authorized security testing only**
- Users assume **all legal responsibility** for tool usage
- Designed for **controlled lab environments and localhost testing**

### Authorized Use Cases
✅ Penetration testing with written authorization  
✅ Security research in isolated environments  
✅ Educational demonstrations in classrooms  
✅ Testing your own infrastructure  
✅ CTF competitions and security challenges  

### Unauthorized Use Cases
❌ Testing systems without permission  
❌ Attacks on third-party infrastructure  
❌ Disruption of production services  
❌ Any malicious or illegal activity  

## Defensive Measures Recommended

This tool helps you understand attack vectors so you can implement defenses:

1. **Rate Limiting**: Limit requests per IP per time window
2. **DDoS Protection**: Use CloudFlare, AWS Shield, or similar services
3. **Connection Throttling**: Limit concurrent connections per source
4. **Monitoring**: Set up alerts for unusual traffic patterns
5. **Redundancy**: Use load balancers and multiple servers
6. **Firewall Rules**: Implement proper firewall configurations
7. **WAF Deployment**: Use Web Application Firewalls for HTTP services

## Troubleshooting

### Permission Errors
```
[ERROR] TCP SYN flood requires root privileges for raw sockets
```
**Solution**: Run with `sudo` for TCP_SYN and ICMP_FLOOD tests

### Module Import Errors
```
[VALIDATION] Missing modules: aiohttp
```
**Solution**: Install missing dependencies with pip

### Network Connectivity Issues
```
[WARNING] Network connectivity issues detected
```
**Solution**: Check network connection and target accessibility

### Port Already in Use
**Solution**: Ensure target port is not blocked by firewall or in use

## Project Structure

```
ddos.py
├── StressTestConfig          # Configuration dataclass
├── NetworkStressTester       # Main testing engine
│   ├── execute_stress_test() # Main orchestration
│   ├── _http_flood_worker()  # HTTP flood worker
│   ├── _tcp_syn_worker()    # TCP SYN worker
│   ├── _udp_flood_worker()   # UDP flood worker
│   ├── _icmp_flood_worker() # ICMP flood worker
│   └── _monitor_progress()  # Statistics monitoring
├── AdvancedStressTester      # Educational features
│   ├── demonstrate_tcp_handshake()
│   ├── analyze_target_defenses()
│   ├── execute_amplification_demo()
│   └── _demonstrate_protocol_fingerprinting()
├── StressTestReporter        # Report generation
│   ├── generate_summary_report()
│   ├── export_json_report()
│   └── print_educational_summary()
└── Utility Functions
    ├── confirm_authorized_target()
    ├── confirm_execution()
    ├── print_legal_notice()
    ├── validate_environment()
    └── setup_advanced_options()
```

## Contributing

This is an educational project. Contributions should:
1. Maintain educational focus
2. Include proper disclaimers
3. Preserve safety mechanisms
4. Add comprehensive documentation

## License and Disclaimer

This tool is provided for educational and authorized security testing purposes only. The authors and contributors:

- **Assume no liability** for misuse of this tool
- **Do not encourage** illegal activity
- **Require** users to obtain proper authorization
- **Strongly recommend** using only on systems you own

Use responsibly and ethically.

---

**Remember**: With great power comes great responsibility. Use this tool to learn, defend, and build more resilient systems - never to cause harm.