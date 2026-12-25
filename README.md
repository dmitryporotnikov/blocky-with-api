# Blocky DNS Server (Fork)

This is a fork of [0xERR0R/blocky](https://github.com/0xERR0R/blocky) that adds REST API support for managing DNS records at runtime.

### What this fork adds

- REST API for creating, updating, and deleting DNS records without restarting the server
- File-based persistence — dynamic records are stored in a YAML file and survive restarts

---

## Quick Start on Linux

### 1. Download the binary

```bash
curl -fLO https://github.com/dmitryporotnikov/blocky-with-api/releases/latest/download/blocky-linux-amd64
curl -fLO https://github.com/dmitryporotnikov/blocky-with-api/releases/latest/download/checksums.txt
sha256sum --check --ignore-missing checksums.txt
sudo install -m 755 blocky-linux-amd64 /usr/local/bin/blocky
```

Each release also includes `blocky-linux-arm64`, `blocky-linux-armv7`, `blocky-windows-amd64.exe`, and `blocky-darwin-arm64`. Every push to `main` publishes a new release tagged `vYYYY.MM.DD-<run number>`.

#### Building from source (alternative)

```bash
# Install the Go version listed in go.mod (distribution packages are often too old)

# Clone this repository
git clone https://github.com/dmitryporotnikov/blocky-with-api.git
cd blocky-with-api

# Build and install
go build -o blocky
sudo install -m 755 blocky /usr/local/bin/blocky
```

### 2. Create a configuration File

Create `/etc/blocky/config.yml`:

```yaml
# configuration documentation: https://0xerr0r.github.io/blocky/latest/configuration/

# HTTP API port - THIS IS REQUIRED FOR REST API
ports:
  dns: 53               # DNS port (UDP/TCP)
  http: 4000            # REST API port

# REST API authentication (optional but recommended)
api:
  apiKey: "your-secret-api-key-here"

upstreams:
  groups:
    # these external DNS resolvers will be used. Blocky picks 2 random resolvers from the list for each query
    default:
      - 45.90.28.169   # Adguard1
      - 45.90.30.169   # Adguard2

# Enable custom DNS with dynamic file persistence
customDNS:
  customTTL: 1h
  dynamicFile: /etc/blocky/records.yaml
  filterUnmappedTypes: true

# optional: use allow/denylists to block queries (for example ads, trackers, adult pages etc.)
blocking:
  denylists:
    ads:
  #    - https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
  clientGroupsBlock:
    default:
      - ads

# optional: logging configuration
log:
  level: info
```

### 3. Create the dynamic records file

Create `/etc/blocky/records.yaml` (can be empty initially):

```yaml
records: {}
```

### 4. Configure systemd-resolved (Ubuntu/Debian), create user and update permissions

By default, systemd-resolved reserves port 53. You need to disable it to free port 53 for blocky:

```bash
# Edit systemd-resolved config
sudo nano /etc/systemd/resolved.conf
# Add: DNSStubListener=no

# Restart systemd-resolved
sudo systemctl restart systemd-resolved
```

```bash
sudo useradd --system --home /var/lib/blocky --shell /usr/sbin/nologin blocky

sudo mkdir -p /etc/blocky
sudo mkdir -p /var/lib/blocky

sudo chown -R blocky:blocky /var/lib/blocky
sudo chown blocky:blocky /etc/blocky/config.yml
sudo chown blocky:blocky /etc/blocky/records.yaml

```

### 5. Create Systemd Service

Create `/etc/systemd/system/blocky.service`:

```ini
[Unit]
Description=Blocky DNS with API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=blocky
Group=blocky
ExecStart=/usr/local/bin/blocky serve -c /etc/blocky/config.yml
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now blocky
```

### 6. Verify it's working

```bash
# Check service status
sudo systemctl status blocky

# View logs
journalctl -u blocky -f

# Check DNS resolution
dig @127.0.0.1 google.com

# Check API is responding (with API key)
curl http://127.0.0.1:4000/api/blocking/status -H "X-API-Key: your-secret-api-key-here"
```

---

## REST API - Dynamic DNS Record Management

The fork adds endpoints to dynamically manage DNS records at runtime.

### Authentication

The REST API supports API key authentication. When `api.apiKey` is configured in `config.yml`, all `/api/*` endpoints require authentication.

Pass the API key using one of these methods:

```bash
# Using X-API-Key header (recommended)
curl -H "X-API-Key: your-secret-api-key-here" http://localhost:4000/api/blocking/status

# Using Authorization header with Bearer scheme
curl -H "Authorization: Bearer your-secret-api-key-here" http://localhost:4000/api/blocking/status
```

### Base URL
```
http://localhost:4000/api
```

### Endpoints

#### List All DNS Records
```bash
curl http://localhost:4000/api/dns/records -H "X-API-Key: your-secret-api-key-here"
```

Response:
```json
{
  "records": [
    {"domain": "myserver.local", "type": "A", "value": "192.168.1.100", "ttl": 3600}
  ]
}
```

#### Add a DNS Record
```bash
curl -X POST http://localhost:4000/api/dns/records \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-secret-api-key-here" \
  -d '{"domain":"myserver.local","type":"A","value":"192.168.1.100","ttl":3600}'
```

Supported record types: `A`, `AAAA`, `TXT`, `CNAME`, `SRV`, `PTR`

#### Update DNS Records for a Domain
```bash
curl -X PUT "http://localhost:4000/api/dns/records/myserver.local" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-secret-api-key-here" \
  -d '{"domain":"myserver.local","type":"A","value":"192.168.1.200","ttl":7200}'
```

#### Delete All Records for a Domain
```bash
curl -X DELETE "http://localhost:4000/api/dns/records/myserver.local" \
  -H "X-API-Key: your-secret-api-key-here"
```

### Other Existing API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/blocking/status` | Get blocking status |
| GET | `/api/blocking/disable?duration=5m` | Disable blocking for duration |
| GET | `/api/blocking/enable` | Enable blocking |
| POST | `/api/lists/refresh` | Refresh allow/denylists |
| POST | `/api/cache/flush` | Clear DNS cache |
| POST | `/api/query` | Perform DNS query |
| GET | `/api/stats` | In-memory DNS statistics (when `statistics.enable` is set) |

The complete OpenAPI definition is served at `/docs/openapi.yaml`.

---

## Configuration Reference

### REST API Authentication

```yaml
api:
  apiKey: "your-secret-api-key-here"  # Required for API authentication
```

When `apiKey` is set, all `/api/*` endpoints require authentication via:
- `X-API-Key` header (recommended)
- `Authorization: Bearer <key>` header

When `apiKey` is not set or empty, the API is accessible without authentication (not recommended for production).

### Custom DNS with Dynamic File

```yaml
customDNS:
  customTTL: 1h                    # Default TTL for records
  dynamicFile: /path/to/records.yaml  # File for dynamic records
  filterUnmappedTypes: true         # Only return matching record types
  mapping:                         # Static mappings (optional)
    "example.com.":
      - "1.2.3.4"
```

### Dynamic Records File Format

The dynamic records file (`records.yaml`) uses this format:

```yaml
records:
  "myserver.local.":
    - type: A
      value: 192.168.1.100
      ttl: 3600
    - type: TXT
      value: "my text record"
      ttl: 3600
```

Records are loaded at startup and written back on every change. Files written by earlier versions of this feature still load.


---

## Original Blocky Documentation

For complete blocky documentation including installation, configuration examples, and advanced features, see the [original project documentation](https://0xerr0r.github.io/blocky/).

---

## License

Apache 2.0 - See [original blocky license](https://github.com/0xERR0R/blocky/blob/main/LICENSE)
