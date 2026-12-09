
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

## Security Notice

This tool is intended for educational purposes, authorised security monitoring and incident investigation.

Only monitor systems and networks that you are authorised to access. Do not expose the dashboard directly to the public internet.


