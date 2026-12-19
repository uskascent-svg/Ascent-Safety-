# Zeek and Suricata network normalization

## Endpoint

Register a network sensor with kind `zeek` or `suricata` using the existing administrator sensor workflow. Send JSON records to:

`POST /api/network-telemetry/normalized`

Headers:

- `X-Sensor-Key: <one-time sensor API key>`
- `Content-Type: application/json`

Body shape:

```json
{
  "source": "zeek",
  "events": [
    {
      "ts": 1790000000,
      "id.orig_h": "10.0.0.8",
      "id.resp_h": "8.8.8.8",
      "id.resp_p": 443,
      "proto": "tcp",
      "conn_state": "SF",
      "orig_bytes": 120,
      "resp_bytes": 450
    }
  ]
}
```

## Supported mappings

- Zeek JSON `conn.log` records -> canonical connection observations.
- Zeek JSON `ssl.log` records -> canonical TLS observations.
- Suricata EVE `flow` records -> canonical connection observations.
- Suricata EVE `tls` records -> canonical TLS observations.

The canonical observations pass through the existing network detector, TLS-baseline, deduplication, event, alert, and SSE pipeline. Unsupported or malformed records are counted as `skipped`; they are not guessed into a detector input. Raw vendor records are not persisted by the normalizer.

## Not yet mapped

Suricata `alert`, `dns`, `http`, `fileinfo`, `anomaly`, and `stats` events are not currently mapped. Zeek notice, DNS, HTTP, files, and weird logs are also not mapped. In particular, a Suricata signature alert is not converted into a generic connection because doing so would discard the signature and its provenance. Add typed mappings and tests before treating those records as supported.

## Operational safeguards

- Use the per-sensor key, not the global ingest key.
- Keep the collector on a trusted network path and rotate the sensor key if exposed.
- Batch no more than 1,000 records per request.
- Monitor `received`, `findings`, `events_created`, `duplicates_skipped`, and `skipped`.
- Confirm timestamp timezone/epoch semantics, sensor clock synchronization, and network direction before production.
- Validate with representative local Zeek/Suricata output. The unit fixtures in this branch are synthetic and do not establish sensor deployment or detection coverage.
