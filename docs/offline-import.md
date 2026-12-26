# Offline import of Wazuh JSON / JSONL exports

Works with no connection to Wazuh. CSV import (M1) is unchanged.

```text
python -m socmation.ingestion.json_cli PATH [--format json|jsonl] [--batch-size N]
docker compose run --rm -v ${PWD}/exports:/exports:ro worker python -m socmation.ingestion.json_cli /exports/alerts.json.gz --format jsonl
```

| Input | Detected by | Example |
|---|---|---|
| JSONL, one object per line | `.jsonl`, `.ndjson`, `.log` (+ `.gz`) | the manager's `/var/ossec/logs/alerts/alerts.json` (use `--format jsonl`; its extension is `.json`) |
| JSON array, search response or one alert | `.json` (+ `.gz`) | a saved `_search` response |

Large exports: JSONL is streamed in batches (`ingestion.json_batch_size`); a JSON document is parsed in memory
up to `ingestion.json_max_document_bytes` (256 MiB), so use JSONL for big files.

## Identity and repeated imports

| Record | `source_index` | `source_doc_id` |
|---|---|---|
| Indexer hit (`_index`, `_id`, `_source`) | `_index` | `_id`: the same identity as the live connector, so file + live store it once |
| Bare alert (no Indexer id) | `wazuh-export` | `sha256:` of the alert's canonical JSON; no Indexer id is invented |

Re-importing a file, or a grown `alerts.json`, stores only alerts not seen before. A bare alert imported from a
file and later read from the Indexer gets two identities and is stored twice; M3 duplicate suppression links
the second as a duplicate (kept, not deleted).

Malformed lines or elements (invalid JSON, not an object, hit without `_source`) become rejections with their
line or element number, keyed by the file's SHA-256, so re-importing the same file replays them. Missing
fields stay null; unconvertible values become normalization issues (M1 rules). The original line (JSONL) or
the record in source key order (JSON) is kept as the raw record.

Imports are recorded as `wazuh_file` ingestion runs and shown as historical, never as live telemetry.
