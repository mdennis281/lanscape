# Models

Pydantic models used throughout LANscape for structured data exchange. All models support `.model_dump()`, `.model_dump_json()`, and `.model_validate()`.

## Import

```python
from lanscape import (
    DeviceResult, ServiceInfo, ProbeResponseInfo,
    DeviceErrorInfo, ScanErrorInfo, ScanWarningInfo,
    ScanMetadata, ScanResults, ScanSummary,
    DeviceStage, ScanStage, StageType, StageProgress,
    StageEvalContext, StageAvailability, WarningCategory,
    PortListSummary, WakeOnLanResult,
)
```

---

## Device Models

### DeviceResult

The primary model for a discovered network device.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `ip` | `str` | *required* | IP address of the device (IPv4 or IPv6) |
| `alive` | `bool \| None` | `None` | Whether the device responded to alive-check |
| `hostname` | `str \| None` | `None` | Resolved hostname (reverse DNS, mDNS, or NetBIOS) |
| `macs` | `List[str]` | `[]` | All discovered MAC addresses (via ARP for IPv4, NDP neighbor cache for IPv6) |
| `manufacturer` | `str \| None` | `None` | MAC vendor/manufacturer name |
| `ipv4_addresses` | `List[str]` | `[]` | All discovered IPv4 addresses for this device (includes the primary IP if it is IPv4, plus any cross-protocol alt IPs) |
| `ipv6_addresses` | `List[str]` | `[]` | All discovered IPv6 addresses for this device (includes the primary IP if it is IPv6, plus any cross-protocol alt IPs) |
| `ports` | `List[int]` | `[]` | Open ports found on the device |
| `stage` | [`DeviceStage`](../config/enums.md#devicestage) | `FOUND` | Current scan stage for this device |
| `ports_scanned` | `int` | `0` | Number of ports that have been tested |
| `services` | `Dict[str, List[int]]` | `{}` | Service name → list of ports mapping (e.g., `{"ssh": [22]}`) |
| `service_info` | `List[ServiceInfo]` | `[]` | Detailed service probe results. If a later stage rescans a port, its result replaces that port's earlier entry here and in `services`. |
| `errors` | `List[DeviceErrorInfo]` | `[]` | Errors encountered during scanning (port scans, service scans, etc.) |

**Computed field:**

| Field | Type | Description |
|-------|------|-------------|
| `mac_addr` | `str` | Primary MAC address (first in `macs` list, or empty string) |

---

### ServiceInfo

Detailed information about a service discovered on an open port.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `port` | `int` | *required* | Port number |
| `service` | `str` | *required* | Identified service name (e.g., `"SSH"`, `"HTTP"`) |
| `request` | `str \| None` | `None` | The probe/request that elicited a response |
| `response` | `str \| None` | `None` | Raw response from the service |
| `probes_sent` | `int` | `0` | Number of probes sent to this port |
| `probes_received` | `int` | `0` | Number of responses received |
| `is_tls` | `bool` | `False` | Whether TLS/SSL was detected |
| `all_responses` | `List[ProbeResponseInfo]` | `[]` | All probe/response pairs collected during the service scan |

The `all_responses` list contains every individual probe attempt and its result, giving you granular visibility into how a service was identified. The top-level `request` / `response` fields hold the *best match*; `all_responses` holds *everything*.

---

### ProbeResponseInfo

A single probe request/response pair from service detection.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `request` | `str \| None` | `None` | Probe payload that was sent |
| `response` | `str \| None` | `None` | Response received from the service |
| `service` | `str` | `"Unknown"` | Service identified for this response |
| `weight` | `int` | `0` | Match confidence weight (higher = more confident) |
| `is_tls` | `bool` | `False` | Whether TLS/SSL was used for this probe |

```python
for device in results.devices:
    for si in device.service_info:
        print(f"Port {si.port}: {si.service}")
        for pr in si.all_responses:
            print(f"  [{pr.weight}] {pr.service} (tls={pr.is_tls})")
            print(f"    Request:  {pr.request}")
            print(f"    Response: {pr.response[:80] if pr.response else 'None'}")
```

---

### DeviceErrorInfo

A serializable representation of an error encountered while scanning a specific device. Errors from all scan phases — alive checks, port scans, and service scans — are collected here.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `source` | `str` | *required* | Method or scan phase where the error occurred (e.g., `"scan_service"`, `"_get_hostname"`) |
| `message` | `str` | *required* | Human-readable error message |
| `traceback` | `str \| None` | `None` | Full Python traceback, if available |

Service scan errors (timeouts, connection failures, event-loop errors) are automatically captured and appended to the device's `errors` list. Previously these were silently swallowed — they now surface as `DeviceErrorInfo` entries.

```python
for device in results.devices:
    if device.errors:
        print(f"{device.ip} had {len(device.errors)} error(s):")
        for err in device.errors:
            print(f"  [{err.source}] {err.message}")
```

---

### WakeOnLanResult

`lanscape.WakeOnLanResult`

The outcome of sending a Wake-on-LAN packet. Returned by [`send_wake_on_lan()`](../net-tools.md#wake-on-lan) and the [`tools.wake_on_lan`](../websocket-server.md#toolswake_on_lan) WebSocket action. It confirms that the packet was sent, not that the device woke.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `mac` | `str` | *required* | Target MAC address, normalised to `AA:BB:CC:DD:EE:FF` |
| `interfaces` | `List[str]` | *required* | Names of the network interfaces the packet was sent from |

---

## Scan Models

### ScanMetadata

Scan progress and status metadata — the "header" for a scan.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `scan_id` | `str` | *required* | Unique scan identifier (UUID) |
| `subnet` | `str` | *required* | Target subnet being scanned |
| `port_list` | `str` | *required* | Name of port list being used |
| `running` | `bool` | `False` | Whether scan is actively running |
| `stage` | [`ScanStage`](../config/enums.md#scanstage) | `INSTANTIATED` | Current scan lifecycle stage |
| `percent_complete` | `float` | `0.0` | Overall progress (0–100) |
| `devices_total` | `int` | `0` | Total IPs in the target range |
| `devices_scanned` | `int` | `0` | IPs checked so far |
| `devices_alive` | `int` | `0` | Devices found alive |
| `port_list_length` | `int` | `0` | Number of ports being tested per device |
| `ports_scanned` | `int` | `0` | Total port tests completed across all devices |
| `ports_total` | `int` | `0` | Total port tests expected (alive devices × ports) |
| `start_time` | `float` | `0.0` | Unix timestamp when scan started |
| `end_time` | `float \| None` | `None` | Unix timestamp when scan ended |
| `run_time` | `int` | `0` | Runtime in seconds |
| `errors` | `List[ScanErrorInfo]` | `[]` | Scan-level errors |
| `warnings` | `List[ScanWarningInfo]` | `[]` | Scan-level warnings |
| `stages` | `List[StageProgress]` | `[]` | Progress snapshot for each pipeline stage (see [StageProgress](#stageprogress)) |
| `current_stage_index` | `int \| None` | `None` | Index of the currently executing stage (0-based). `None` when no stage is running. |

The `stages` and `current_stage_index` fields are populated when scans run through the [pipeline architecture](../scanner/scan-pipeline.md). They are always present — legacy `ScanConfig` scans auto-convert to a pipeline internally.

---

### StageProgress

Progress snapshot for a single pipeline stage. Available in `ScanMetadata.stages`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `stage_name` | `str` | *required* | Human-readable stage name (e.g. `"ICMP Discovery"`) |
| `stage_type` | [`StageType`](../config/enums.md#stagetype) | *required* | Stage type identifier |
| `total` | `int` | `0` | Total work items in this stage |
| `completed` | `int` | `0` | Completed work items |
| `finished` | `bool` | `False` | Whether the stage has finished executing |
| `skipped` | `bool` | `False` | Whether the stage was skipped by a guard |
| `skip_reason` | `str \| None` | `None` | Reason the stage was skipped (e.g. `"ICMP+ARP requires a local subnet"`) |

```python
meta = scan.results.get_metadata()
for i, stage in enumerate(meta.stages):
    if stage.skipped:
        marker = "⊘"
        detail = stage.skip_reason
    elif stage.finished:
        marker = "✓"
        detail = "done"
    else:
        marker = "▶" if i == meta.current_stage_index else "·"
        pct = (stage.completed / stage.total * 100) if stage.total else 0
        detail = f"{pct:.0f}%"
    print(f"  {marker} {stage.stage_name}: {detail}")
```

---

### ScanResults

Complete scan results — the full export format.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `metadata` | `ScanMetadata` | *required* | Scan status and progress |
| `devices` | `List[DeviceResult]` | `[]` | All discovered devices sorted by IP |
| `config` | `Dict[str, Any] \| None` | `None` | The `ScanConfig` serialized as a dict |

**Example:**

```python
results = scan.results.to_results()
data = results.model_dump_json(indent=2)  # Full JSON export
```

---

### ScanSummary

Lightweight scan summary for progress display.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `metadata` | `ScanMetadata` | *required* | Scan status and progress |
| `ports_found` | `List[int]` | `[]` | All unique open ports found across all devices |
| `services_found` | `List[str]` | `[]` | All unique service names identified |
| `warnings` | `List[ScanWarningInfo]` | `[]` | Scan-level warnings (see [ScanWarningInfo](#scanwarninginfo)) |

---

### ScanErrorInfo

A serializable representation of a scan-level error (as opposed to per-device errors).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `basic` | `str` | *required* | Brief error summary |
| `traceback` | `str \| None` | `None` | Full traceback if available |

---

### ScanWarningInfo

A scan-level warning with backend-owned Markdown formatting. Warnings are grouped by category in the UI, and each warning has a short title (always visible) and an optional body (shown on expand).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `category` | [`WarningCategory`](../config/enums.md#warningcategory) | *required* | Warning category for UI grouping |
| `title` | `str` | *required* | Short Markdown summary (shown collapsed) |
| `body` | `str \| None` | `None` | Longer Markdown details (shown on expand) |
| `stage` | `str \| None` | `None` | Stage name when the warning occurred |
| `timestamp` | `float \| None` | `None` | Unix timestamp |

#### Categories

| Category | When emitted |
|----------|-------------|
| `concurrency` | Thread multiplier reduced due to job failures |
| `stage_skip` | A pipeline stage was skipped by its guard |
| `capability` | A feature is degraded (e.g., missing dependency, permission fallback) |
| `resilience` | A job failed permanently after all retries, or a subsystem refresh failed |

```python
for warning in results.metadata.warnings:
    print(f"[{warning.category.value}] {warning.title}")
    if warning.body:
        print(f"  {warning.body}")
```

---

## Pipeline Models

### StageEvalContext

`lanscape.StageEvalContext`

Environment context used by stage guards to decide whether a stage should run or be skipped. See the [Scan Pipeline — StageEvalContext](../scanner/scan-pipeline.md#stageevalcontext) section for full details and examples.

| Field | Type | Description |
|-------|------|-------------|
| `subnet` | `str` | Target subnet string |
| `is_ipv6` | `bool` | Whether every target entry is IPv6 (a mixed IPv4/IPv6 list is `False`) |
| `is_local` | `bool` | Whether any part of the target (CIDR, range, address or list) overlaps a local interface |
| `matching_interface` | `str \| None` | Name of the overlapping local interface |
| `arp_supported` | `bool` | Whether the system supports ARP |
| `os_platform` | `str` | Normalised OS: `"windows"`, `"linux"`, or `"darwin"` |

### StageAvailability

`lanscape.StageAvailability`

Whether a stage type can run for a given subnet on this system. Returned by [`get_stage_availability()`](../scanner/scan-pipeline.md#checking-stage-availability) and the [`tools.stage_availability`](../websocket-server.md#toolsstage_availability) WebSocket action.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `stage_type` | [`StageType`](../config/enums.md#stagetype) | *required* | Stage type identifier |
| `beta` | `bool` | *required* | Experimental stage; behaviour may still change |
| `available` | `bool` | *required* | Whether the stage can run for this subnet |
| `reason` | `str \| None` | `None` | Why the stage can't run (`None` when available) |

```python
from lanscape import get_stage_availability

a = next(x for x in get_stage_availability("fd00::/64") if x.stage_type.value == "arp_query")
a.model_dump(mode="json")
# {"stage_type": "arp_query", "beta": True, "available": False, "reason": "ARP query is IPv4-only"}
```

---

## Port Models

### PortListSummary

`lanscape.PortListSummary`

A port list's name and size, returned by `PortManager.get_port_list_summaries()`. See [PortManager — PortListSummary](../port-manager.md#portlistsummary) for details.

| Field | Type | Description |
|-------|------|-------------|
| `name` | `str` | Port list name (without the `.json` extension) |
| `count` | `int` | Number of ports in the list |
