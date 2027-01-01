# WebSocket Server

LANscape includes a built-in WebSocket server that exposes all scanning, port management, and utility functionality over a persistent connection with real-time push updates.

## Quick Start

From module:
```sh
# start lanscape module without a UI
python -m lanscape --ws-server
```

From the code:
```python
from lanscape.ui.ws import WebSocketServer, run_server

# Option 1: Blocking convenience function
run_server(host="127.0.0.1", port=8766)

# Option 2: Async control
import asyncio

async def main():
    server = WebSocketServer(host="0.0.0.0", port=8766)
    await server.start()
    # ... your logic ...
    await server.stop()

asyncio.run(main())
```

Connect from any WebSocket client:

```
ws://127.0.0.1:8766
```

---

## Protocol

All messages are JSON. There are four message types:

### Request (client → server)

```json
{
  "type": "request",
  "id": "optional-correlation-id",
  "action": "scan.start",
  "params": { "subnet": "192.168.1.0/24", "port_list": "medium" }
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `type` | `"request"` | yes | Always `"request"` |
| `id` | `string` | no | Echoed back in the response for correlation |
| `action` | `string` | yes | The action to invoke (see [Actions](#actions) below) |
| `params` | `object` | no | Parameters for the action |

### Response (server → client)

```json
{
  "type": "response",
  "id": "optional-correlation-id",
  "action": "scan.start",
  "data": { "scan_id": "abc-123", "status": "running" },
  "success": true
}
```

| Field | Type | Description |
|-------|------|-------------|
| `type` | `"response"` | Always `"response"` |
| `id` | `string` | Echoed from the request |
| `action` | `string` | The action that was handled |
| `data` | `any` | Response payload |
| `success` | `boolean` | `true` if the action succeeded |

### Error (server → client)

```json
{
  "type": "error",
  "id": "optional-correlation-id",
  "action": "scan.start",
  "error": "Scan not found: xyz",
  "traceback": "..."
}
```

| Field | Type | Description |
|-------|------|-------------|
| `type` | `"error"` | Always `"error"` |
| `id` | `string` | Echoed from the request (if present) |
| `action` | `string` | The action that failed |
| `error` | `string` | Human-readable error message |
| `traceback` | `string` | Full Python traceback (debug) |

### Event (server → client, push)

```json
{
  "type": "event",
  "event": "scan.update",
  "data": { "scan_id": "abc-123", "devices": [...], "metadata": {...} }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `type` | `"event"` | Always `"event"` |
| `event` | `string` | Event name (see [Events](#events) below) |
| `data` | `any` | Event payload |

---

## Connection Lifecycle

On connect the server sends a `connection.established` event:

```json
{
  "type": "event",
  "event": "connection.established",
  "data": {
    "client_id": "uuid-string",
    "actions": ["scan.start", "scan.get", "port.list", "..."]
  }
}
```

Save the `client_id` — you'll need it for `scan.subscribe` and `scan.get_delta`.

---

## Actions

### Scan Actions

#### `scan.start`

Start a new network scan (non-blocking). Accepts either legacy [ScanConfig](config/scan-config.md) fields or a [PipelineConfig](config/pipeline-config.md) with explicit stages.

**Params** — either format:

**Legacy format** (any [ScanConfig](config/scan-config.md) field):

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `subnet` | `string` | yes | Target subnet — IPv4 or IPv6 (e.g. `"192.168.1.0/24"`, `"fd00::/120"`, `"fd00::1-fd00::ff"`) |
| `port_list` | `string` | no | Port list name (`"small"`, `"medium"`, `"large"`, `"full"`, or custom) |
| `lookup_type` | `string[]` | no | Discovery methods (e.g. `["ICMP_THEN_ARP"]`) |
| `t_multiplier` | `int` | no | Thread multiplier |
| `task_scan_ports` | `bool` | no | Enable port scanning |
| `task_scan_port_services` | `bool` | no | Enable service detection |
| *...other* | | no | See [ScanConfig](config/scan-config.md) for all fields |

**Pipeline format** (when `stages` key is present):

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `subnet` | `string` | yes | Target subnet |
| `stages` | `array` | yes | Ordered list of `{ stage_type, config }` objects. See [PipelineConfig](config/pipeline-config.md). |
| `resilience` | `object` | no | `{ t_multiplier, failure_retry_cnt, ... }` |
| `hostname_config` | `object` | no | `{ retries, retry_delay }` |

> **Auto-detection:** When the `params` object contains a `stages` key, the server parses it as `PipelineConfig`. Otherwise it's treated as a legacy `ScanConfig`.

**Pipeline format example:**

```json
{
  "type": "request",
  "action": "scan.start",
  "params": {
    "subnet": "192.168.1.0/24",
    "stages": [
      { "stage_type": "icmp_arp_discovery", "config": {} },
      { "stage_type": "port_scan", "config": { "port_list": "medium" } }
    ]
  }
}
```

**Response data:**

```json
{ "scan_id": "abc-123", "status": "running" }
```

---

#### `scan.start_sync`

Start a scan and wait until it completes before responding. Same params as `scan.start` — accepts both legacy `ScanConfig` and `PipelineConfig` formats.

**Response data:**

```json
{ "scan_id": "abc-123", "status": "complete" }
```

---

#### `scan.get`

Get full scan results.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | `string` | yes | The scan ID |

**Response data:** Full [ScanResults](models/overview.md) object (devices, metadata, etc.)

---

#### `scan.get_delta`

Get only data that changed since the last call (per client). Ideal for polling or supplementing subscriptions.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | `string` | yes | The scan ID |
| `client_id` | `string` | no | Client identifier (defaults to `"default"`) |

**Response data:**

```json
{
  "scan_id": "abc-123",
  "running": true,
  "has_changes": true,
  "devices": [ { "ip": "192.168.1.5", "alive": true, "hostname": "router", ... } ],
  "metadata": {
    "percent_complete": 0.45,
    "stage": "port_scan",
    "...": "..."
  }
}
```

Only devices and metadata that changed since the last call are included.

---

#### `scan.summary`

Get a lightweight progress summary.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | `string` | yes | The scan ID |

**Response data:** [ScanSummary](models/overview.md#scansummary)

---

#### `scan.terminate`

Stop a running scan.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | `string` | yes | The scan ID |

**Response data:**

```json
{ "success": true, "scan_id": "abc-123" }
```

The response is sent once the scan has stopped, or after 10 seconds if in-flight probes are still finishing. In that case `scan.get` reports `metadata.stage` as `terminating` until the `scan.terminated` event arrives. Other clients are not held up while it waits.

---

#### `scan.subscribe`

Subscribe to real-time push updates for a scan. The server will send `scan.update` events every ~500ms with delta data.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | `string` | yes | The scan ID |
| `client_id` | `string` | yes | Your client ID (from `connection.established`) |

**Response data:**

```json
{ "subscribed": true, "scan_id": "abc-123", "client_id": "uuid" }
```

---

#### `scan.unsubscribe`

Unsubscribe from scan updates.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | `string` | yes | The scan ID |
| `client_id` | `string` | yes | Your client ID |

**Response data:**

```json
{ "unsubscribed": true, "scan_id": "abc-123", "client_id": "uuid" }
```

---

#### `scan.list`

List all scans (active and completed).

**Params:** none

**Response data:** Array of scan list items with `scan_id`, `subnet`, `running`, `stage`, etc.

---

#### `scan.get_port_detail`

Get detailed service-probe results for a specific port on a discovered device. Returns every probe/response pair collected during the service scan, useful for inspecting *how* a service was identified.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `scan_id` | `string` | yes | The scan ID |
| `ip` | `string` | yes | Device IP address |
| `port` | `int` | yes | Port number to inspect |

**Response data:**

```json
{
  "port": 443,
  "service": "HTTPS",
  "probes_sent": 5,
  "probes_received": 2,
  "is_tls": true,
  "responses": [
    {
      "response": "HTTP/1.1 200 OK...",
      "service": "HTTPS",
      "probes": ["GET / HTTP/1.1..."],
      "is_tls": true
    }
  ]
}
```

| Response field | Type | Description |
|----------------|------|-------------|
| `port` | `int` | The requested port |
| `service` | `string` | Best-match service name |
| `probes_sent` | `int` | Total probes sent across all attempts |
| `probes_received` | `int` | Total responses received |
| `is_tls` | `bool` | Whether any probe detected TLS |
| `responses` | `array` | Individual probe/response groups (see below) |

Each entry in `responses`:

| Field | Type | Description |
|-------|------|-------------|
| `response` | `string \| null` | Raw response text |
| `service` | `string` | Service identified for this response |
| `probes` | `string[]` | Probe payloads that produced this response |
| `is_tls` | `bool` | Whether TLS was used for this probe |

If the port has no service info (e.g. it was open but unprobed), `responses` will be an empty array with zeroed counters.

---

### Port Actions

#### `port.list`

Get all available port list names, sorted alphabetically. Use [`port.list_summary`](#portlist_summary) to get them ordered by size.

**Params:** none

**Response data:**

```json
["full", "large", "medium", "small"]
```

---

#### `port.list_summary`

Get port lists with their port counts, ordered smallest list first (ties broken by name). A list whose stored data is invalid is reported with `count: 0`. Each entry is a dumped [`PortListSummary`](port-manager.md#portlistsummary).

**Params:** none

**Response data:**

```json
[
  { "name": "small", "count": 20 },
  { "name": "medium", "count": 148 },
  { "name": "large", "count": 6085 },
  { "name": "full", "count": 65535 }
]
```

---

#### `port.get`

Get a specific port list.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | `string` | yes | Port list name |

**Response data:** Object mapping port numbers to service names:

```json
{ "22": "ssh", "80": "http", "443": "https" }
```

---

#### `port.create`

Create a new port list.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | `string` | yes | Name for the new list — 1–64 letters, digits, `_` or `-` |
| `ports` | `object` | yes | Non-empty port-to-service mapping (e.g. `{"8080": "http-alt"}`); ports 0–65535, service names as strings |

**Response data:**

```json
{ "success": true, "name": "my-list" }
```

**Errors:** checked in this order, each returned as an [error message](#error-server--client) with the `error` text shown:

| Condition | `error` |
|-----------|---------|
| Invalid name | `Invalid port list name '<name>'. Use 1-64 letters, digits, '_' or '-'.` |
| Name already taken | `Port list '<name>' already exists.` |
| Invalid port data | `Invalid port data: expected a non-empty mapping of port numbers (0-65535) to service name strings.` |

---

#### `port.update`

Update an existing port list.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | `string` | yes | Port list name |
| `ports` | `object` | yes | New non-empty port-to-service mapping; replaces the existing list |

**Response data:**

```json
{ "success": true, "name": "my-list" }
```

**Errors:** checked in this order, each returned as an [error message](#error-server--client):

| Condition | `error` |
|-----------|---------|
| No list with that name | `Port list '<name>' does not exist.` |
| Invalid port data | `Invalid port data: expected a non-empty mapping of port numbers (0-65535) to service name strings.` |

---

#### `port.delete`

Delete a port list.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | `string` | yes | Port list name |

**Response data:**

```json
{ "success": true, "name": "my-list" }
```

---

### Tools Actions

#### `tools.subnet_test`

Validate a subnet string and get its host count.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `subnet` | `string` | yes | Subnet to validate — IPv4 or IPv6 (e.g. `"192.168.1.0/24"`, `"fd00::/120"`) |

**Response data:**

```json
{ "valid": true, "msg": "254 IPs", "count": 254 }
```

On failure:

```json
{ "valid": false, "msg": "invalid subnet", "error": "...", "count": -1 }
```

---

#### `tools.subnet_list`

List all network subnets detected on the host machine. The primary subnet is sorted first.

**Params:** none

**Response data:** Array of subnet info objects:

```json
[
  { "subnet": "192.168.1.0/24", "address_cnt": 254, "interface": "eth0" },
  { "subnet": "fd00::/64", "address_cnt": 100000, "interface": "eth0" }
]
```

Each object includes:

| Key | Type | Description |
|-----|------|-------------|
| `subnet` | `string` | Subnet in CIDR notation |
| `address_cnt` | `int` | Number of scannable hosts in the subnet (capped at 100,000 for large IPv6 subnets) |
| `interface` | `string` | Network interface name (e.g., `"eth0"`, `"Wi-Fi"`) |

---

#### `tools.config_defaults`

Get the built-in scan configuration presets. ARP-dependent presets are automatically adjusted if ARP is not supported.

**Params:** none

**Response data:** Object mapping preset names to [ScanConfig](config/scan-config.md) dicts:

```json
{
  "balanced": { "port_list": "medium", "lookup_type": ["ICMP_THEN_ARP"], "..." },
  "accurate": { "..." },
  "fast": { "..." }
}
```

---

#### `tools.arp_supported`

Check if ARP scanning is available on the current system.

**Params:** none

**Response data:**

```json
{ "supported": true }
```

---

#### `tools.stage_availability`

Report, for every stage type, whether it can run against a subnet and whether it is beta. Uses the same guards the pipeline applies before each stage, so the UI can disable stages that would only be skipped (e.g. `arp_discovery` on a system without raw ARP). See [Checking stage availability](scanner/scan-pipeline.md#checking-stage-availability).

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `subnet` | `string` | yes | Target subnet — any format accepted by `scan.start` |

**Response data:** one [StageAvailability](models/overview.md#stageavailability) per stage type:

```json
{
  "stages": [
    { "stage_type": "icmp_discovery", "beta": false, "available": true, "reason": null },
    { "stage_type": "arp_query", "beta": true, "available": true, "reason": null },
    { "stage_type": "ipv6_ndp_discovery", "beta": false, "available": false, "reason": "NDP discovery is IPv6-only" }
  ]
}
```

On failure (missing `subnet` or an evaluation error):

```json
{ "stages": [], "error": "subnet is required" }
```

---

#### `tools.app_info`

Get application name, version, and the active runtime arguments with their CLI metadata.

**Params:** none

**Response data:**

```json
{
  "name": "LANscape",
  "version": "3.0.1",
  "runtime_args": {
    "ui_port": 5001,
    "ws_port": 8766,
    "loglevel": "INFO",
    "persistent": false,
    "debug": false,
    "ws_server": false,
    "mdns_enabled": true,
    "printer_safety": true
  },
  "runtime_arg_meta": {
    "ui_port": { "flag": "--ui-port", "help": "Port for the web UI (default: auto)" },
    "ws_port": { "flag": "--ws-port", "help": "Port for WebSocket server (default: 8766)" },
    "mdns_enabled": { "flag": "--mdns-off", "help": "Disable mDNS service discovery" }
  }
}
```

- `runtime_args` is dumped dynamically from the `RuntimeArgs` Pydantic model — every field with a non-`None` value is included, so adding a new arg on the backend automatically appears here.
- `runtime_arg_meta` is sourced from the same argparse parser used at startup. Each entry exposes the CLI `flag` and `help` text per RuntimeArgs field. Inverse flags (e.g. `--mdns-off` toggles `mdns_enabled`) are keyed by the field name, not the argparse dest.
- ARP and update fields (`arp_supported`, `update_available`, `latest_version`) are NOT returned by `app_info` — they live on the separate `tools.arp_supported` and `tools.update_check` actions so this fast path stays free of network calls.

---

#### `tools.wake_on_lan`

Broadcast a Wake-on-LAN magic packet from every active IPv4 interface on the server. See [Wake-on-LAN](net-tools.md#wake-on-lan) for what the device and network need.

| Param | Type | Required | Description |
|-------|------|----------|-------------|
| `mac` | `string` | yes | MAC address of the device to wake (colon, dash, dot or no separators) |

**Response data:** a [WakeOnLanResult](models/overview.md#wakeonlanresult):

```json
{ "mac": "AA:BB:CC:DD:EE:FF", "interfaces": ["eth0"] }
```

A response means the packet was sent, not that the device woke.

A missing or malformed `mac`, or a packet that could not be sent from any interface, returns an [error message](#error-server--client) instead:

```json
{
  "type": "error",
  "id": "1",
  "action": "tools.wake_on_lan",
  "error": "Invalid MAC address: 'nope'",
  "traceback": "..."
}
```

---

### Debug Actions

> **Requires `debug_mode=True`** — these actions are only available when the server is started with debug mode enabled. See [Server Configuration](#server-configuration).

#### `debug.job_stats`

Get current job statistics (running/finished counts and timing data).

**Params:** none

**Response data:**

```json
{
  "running": { "scan_devices": 3 },
  "finished": { "scan_devices": 12, "port_scan": 8 },
  "timing": { "scan_devices": { "avg": 0.45, "max": 1.2 } }
}
```

---

#### `debug.job_stats_reset`

Reset all accumulated job statistics.

**Params:** none

**Response data:**

```json
{ "success": true }
```

---

#### `debug.clear_arp`

Flush the system IPv4 ARP cache. Requires elevated privileges on most platforms.

**Params:** none

**Response data:**

```json
{ "success": true }
```

On failure:

```json
{ "success": false, "error": "All ARP flush commands failed", "details": ["..."] }
```

---

#### `debug.clear_ndp`

Flush the system IPv6 NDP (Neighbor Discovery Protocol) cache. Requires elevated privileges on most platforms.

**Params:** none

**Response data:**

```json
{ "success": true }
```

On failure:

```json
{ "success": false, "error": "All NDP flush commands failed", "details": ["..."] }
```

---

## Events

Events are server-initiated push messages. You receive them after subscribing to a scan.

| Event | Description | Data |
|-------|-------------|------|
| `connection.established` | Sent on connect | `{ client_id, actions[] }` |
| `scan.update` | Delta update for a running scan (~500ms) | `{ scan_id, running, has_changes, devices[], metadata }` |
| `scan.complete` | Scan ended without being terminated. If it failed partway, `scan.get` returns the failure in `metadata.errors` | Final delta with `metadata.running = false` |
| `scan.terminated` | Scan was terminated by the user | Final delta with `metadata.stage = "terminated"` |

### Delta Updates

The server uses content hashing to track what each client has already seen. `scan.update` events only contain **changed** devices and metadata — not the full result set. This keeps bandwidth low during large scans.

The delta payload matches `scan.get_delta` response format:

```json
{
  "scan_id": "abc-123",
  "running": true,
  "has_changes": true,
  "devices": [],
  "metadata": {
    "percent_complete": 0.72,
    "stage": "port_scan",
    "devices_total": 254,
    "devices_scanned": 183,
    "devices_alive": 12
  }
}
```

---

## Full Example

```python
import asyncio
import json
import websockets

async def main():
    async with websockets.connect("ws://127.0.0.1:8766") as ws:
        # 1. Receive welcome event
        welcome = json.loads(await ws.recv())
        client_id = welcome["data"]["client_id"]
        print(f"Connected as {client_id}")

        # 2. Start a scan
        await ws.send(json.dumps({
            "type": "request",
            "id": "1",
            "action": "scan.start",
            "params": {"subnet": "192.168.1.0/24", "port_list": "small"}
        }))
        resp = json.loads(await ws.recv())
        scan_id = resp["data"]["scan_id"]

        # 3. Subscribe to live updates
        await ws.send(json.dumps({
            "type": "request",
            "id": "2",
            "action": "scan.subscribe",
            "params": {"scan_id": scan_id, "client_id": client_id}
        }))
        await ws.recv()  # subscription confirmation

        # 4. Listen for updates until scan completes
        while True:
            msg = json.loads(await ws.recv())
            if msg["type"] == "event":
                if msg["event"] == "scan.update":
                    meta = msg["data"].get("metadata", {})
                    pct = meta.get("percent_complete", 0)
                    print(f"Progress: {pct:.0%}")
                elif msg["event"] in ("scan.complete", "scan.terminated"):
                    print(f"Scan finished: {msg['event']}")
                    break

        # 5. Get full results
        await ws.send(json.dumps({
            "type": "request",
            "id": "3",
            "action": "scan.get",
            "params": {"scan_id": scan_id}
        }))
        results = json.loads(await ws.recv())
        for device in results["data"]["devices"]:
            print(f"  {device['ip']} - {device.get('hostname', '?')}")

asyncio.run(main())
```

---

## Server Configuration

| Parameter | Default | Description |
|-----------|---------|-------------|
| `host` | `127.0.0.1` | Bind address |
| `port` | `8766` | WebSocket port |
| `on_client_change` | `None` | Callback `(int) -> None` fired when client count changes |
| `debug_mode` | `False` | Enable [debug actions](#debug-actions) (job stats, cache flushing) |

```python
server = WebSocketServer(
    host="0.0.0.0",
    port=9000,
    on_client_change=lambda count: print(f"{count} clients connected"),
    debug_mode=True  # enables debug.* actions
)
)
```

---

## HTTP API

When running the built-in web server (`start_webapp_server`), a lightweight HTTP API is available alongside the WebSocket server.

### `GET /api/discover`

Returns connection info for this server and any other LANscape instances discovered on the local network via mDNS.

**Response:**

```json
{
  "mdns_enabled": true,
  "default_route": "http://192.168.1.50:5001",
  "instances": [
    {
      "host": "192.168.1.100",
      "ws_port": 8766,
      "http_port": 5001,
      "version": "3.1.0",
      "hostname": "server-2"
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `mdns_enabled` | `bool` | Whether mDNS discovery is active on this server |
| `default_route` | `string` | Preferred connection URL for this server (uses LAN IP when available) |
| `instances` | `array` | Other LANscape instances found via mDNS (empty when mDNS is disabled or no peers found) |

Each instance entry:

| Field | Type | Description |
|-------|------|-------------|
| `host` | `string` | IP address of the discovered instance |
| `ws_port` | `int` | WebSocket port |
| `http_port` | `int` | HTTP port |
| `version` | `string` | LANscape version running on that instance |
| `hostname` | `string` | Machine hostname |

---

## mDNS Discovery

The server can advertise itself on the local network and discover other LANscape instances using mDNS/DNS-SD (service type `_lanscape._tcp.local.`). This is managed by the `DiscoveryService` class.

mDNS is **enabled by default**. Disable it with the `--mdns-off` CLI flag:

```bash
python -m lanscape --mdns-off
```

When disabled, `/api/discover` still responds but with `mdns_enabled: false` and an empty `instances` list.

---

## CLI Arguments

| Argument | Default | Description |
|----------|---------|-------------|
| `--port` | `5001` | HTTP server port |
| `--ws-port` | `8766` | WebSocket server port |
| `--loglevel` | `INFO` | Log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`) |
| `--debug` | — | Shorthand for `--loglevel DEBUG` |
| `--persistent` | — | Don't auto-shutdown when browser closes |
| `--ws-server` | — | Start WebSocket server only (no UI) |
| `--mdns-off` | — | Disable mDNS service discovery |
| `--logfile` | — | Log output to the specified file path |
