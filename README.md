
# Linux Incident Investigation

A lightweight web-based Linux security monitoring and incident investigation tool. It supports system monitoring, evidence collection, network traffic analysis and incident response.

## Features

- Real-time CPU, memory and network traffic monitoring
- Apache and SSH log monitoring
- Security alerts and abnormal activity detection
- System and network evidence collection
- File integrity monitoring
- System baseline and change detection
- Daily network traffic and inbound TCP connection records
- Incident timeline and investigation notes

## Requirements

- Ubuntu or Debian-based Linux
- Python 3
- No additional Python libraries or external database services required

## Installation

### 1. Install the required packages

```bash
sudo apt update
sudo apt install -y git python3 apache2 openssh-server iproute2 procps lsof util-linux kmod tcpdump
```

Enable and start Apache and SSH services

```bash
sudo systemctl enable --now apache2 ssh
```

Verify that both services are running:

```bash
sudo systemctl status apache2 ssh --no-pager
```

### 2. Download the source code

```bash
git clone https://github.com/lij008/linux-incident-investigation.git
cd linux-incident-investigation
chmod +x run.sh capture-network.sh
```

### 3. Configure log access permissions

```bash
sudo usermod -aG adm,systemd-journal "$USER"
```

Log out and log back in for the permissions to take effect. Only grant these permissions on an authorised system.

### 4. Start the application

```bash
./run.sh
```

Open your browser and visit:

http://127.0.0.1:8080

Do not run the application as root.


## Network Monitoring (Optional)

Identify your network interface:

```bash
ip -br addr
```

Open another terminal and start the network capture:

```bash
./capture-network.sh ens192
```

Replace `ens192` with your network interface name.

This enables the collection of inbound IPv4 TCP connection attempts. Historical records are available under Evidence Collection > Network.

Press Ctrl+C to stop network capture.


## Incident Simulation Scripts

Two additional scripts are provided to generate security events for incident investigation.

### HTTP Request Test (http_test.py)

Generates concurrent HTTP requests to test web server activity and HTTP request-rate detection.

Install the dependency:

```bash
sudo apt install -y python3-aiohttp
```

Usage:

```bash
python3 http_test.py TARGET_IP
```
Replace `TARGET_IP` with the IP address of your authorised lab VM.
The test runs for 30 seconds with 10 concurrent workers.


### SSH Authentication Test (hydra_ssh.sh)

Uses Hydra to generate SSH authentication attempts for testing failed login monitoring and security alerts.

Requires Hydra and the Metasploit password wordlist on Kali Linux.

Usage:

```bash
chmod +x hydra_ssh.sh
./hydra_ssh.sh TARGET_IP
```

Replace `TARGET_IP` with the IP address of your authorised lab VM.

Press Ctrl+C to stop the test.

Only use this script within an authorised and isolated laboratory environment.


### Security Notice

These scripts are intended for educational purposes and must only be used within authorised and isolated laboratory environments.



Only monitor systems and networks that you are authorised to access. Do not expose the dashboard directly to the public internet.


