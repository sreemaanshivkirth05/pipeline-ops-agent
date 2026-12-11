"""Tests for TLC partition metadata collection.

The network fetch itself is not tested here -- that would make the suite
depend on nyc.gov being up. What is tested is everything around it: the range
reader against a local server, and the change detection against synthetic
partition records. Both are the parts that can be wrong silently.
"""

from __future__ import annotations

import http.server
import os
import re
import socketserver
import threading

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from warehouse import tlc

# --------------------------------------------------------------------------
# HTTPRangeFile
# --------------------------------------------------------------------------


class _RangeHandler(http.server.BaseHTTPRequestHandler):
    """Minimal static server that honours Range. http.server does not."""

    payload = b""
    stats = {"bytes": 0, "requests": 0, "ranges": []}
    supports_range = True

    def log_message(self, *args):  # keep test output quiet
        pass

    def do_GET(self):
        data = self.payload
        rng = self.headers.get("Range")
        type(self).stats["requests"] += 1

        if rng and self.supports_range:
            m = re.match(r"bytes=(\d*)-(\d*)", rng)
            start_s, end_s = m.group(1), m.group(2)
            if start_s == "":  # suffix range: bytes=-N
                start, end = len(data) - int(end_s), len(data) - 1
            else:
                start = int(start_s)
                end = int(end_s) if end_s else len(data) - 1
            start, end = max(0, start), min(end, len(data) - 1)
            body = data[start : end + 1]
            type(self).stats["bytes"] += len(body)
            type(self).stats["ranges"].append((start, end))
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            type(self).stats["bytes"] += len(data)
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


@pytest.fixture
def parquet_server(tmp_path):
    """Serve a real multi-row-group parquet file over HTTP with Range."""
    table = pa.table(
        {
            "VendorID": pa.array(list(range(1, 60001)), pa.int64()),
            "trip_distance": pa.array(
                [float(i % 17) for i in range(60000)], pa.float64()
            ),
            "congestion_surcharge": pa.array([2.5] * 60000, pa.float64()),
        }
    )
    path = tmp_path / "sample.parquet"
    pq.write_table(table, path, row_group_size=5000)

    _RangeHandler.payload = path.read_bytes()
    _RangeHandler.stats = {"bytes": 0, "requests": 0, "ranges": []}
    _RangeHandler.supports_range = True

    server = socketserver.TCPServer(("127.0.0.1", 0), _RangeHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        yield {
            "url": f"http://127.0.0.1:{port}/sample.parquet",
            "size": os.path.getsize(path),
            "table": table,
            "stats": _RangeHandler.stats,
        }
    finally:
        server.shutdown()


def test_reads_schema_without_downloading_file(parquet_server):
    """The whole approach rests on this: schema for a fraction of the bytes."""
    handle = tlc.HTTPRangeFile(parquet_server["url"])
    pf = pq.ParquetFile(handle)

    assert [f.name for f in pf.schema_arrow] == parquet_server["table"].column_names
    assert pf.metadata.num_rows == parquet_server["table"].num_rows

    moved = parquet_server["stats"]["bytes"]
    assert moved < parquet_server["size"] * 0.25, (
        f"read {moved} of {parquet_server['size']} bytes -- "
        "footer-only reading is not working"
    )


def test_tail_is_cached_so_footer_costs_one_request(parquet_server):
    handle = tlc.HTTPRangeFile(parquet_server["url"])
    pq.ParquetFile(handle)
    assert handle.requests <= 2, f"expected 1-2 range requests, made {handle.requests}"


def test_size_is_read_from_content_range(parquet_server):
    handle = tlc.HTTPRangeFile(parquet_server["url"])
    assert handle.size == parquet_server["size"]


def test_seek_and_read_match_the_real_bytes(parquet_server):
    handle = tlc.HTTPRangeFile(parquet_server["url"])
    handle.seek(0)
    assert handle.read(4) == b"PAR1"
    handle.seek(-4, os.SEEK_END)
    assert handle.read(4) == b"PAR1"


def test_server_ignoring_range_is_reported_not_silently_accepted(parquet_server):
    """A CDN that ignores Range would quietly pull gigabytes. Fail loudly."""
    _RangeHandler.supports_range = False
    handle = tlc.HTTPRangeFile(parquet_server["url"])
    with pytest.raises(tlc.RangeNotSupported):
        _ = handle.size


def test_missing_partition_is_recorded_not_raised(monkeypatch):
    """TLC publishes on a lag; absent months must not kill the sweep."""
    import urllib.error

    def boom(self):
        raise urllib.error.HTTPError(self.url, 403, "Forbidden", {}, None)

    monkeypatch.setattr(tlc.HTTPRangeFile, "size", property(boom))
    rec = tlc.read_partition_metadata("yellow", 2099, 1)
    assert rec["available"] is False
    assert "403" in rec["error"]
    assert rec["partition"] == "2099-01"


# --------------------------------------------------------------------------
# change detection
# --------------------------------------------------------------------------


def _part(partition, columns, rows, dataset="yellow"):
    year, month = partition.split("-")
    return {
        "dataset": dataset,
        "year": int(year),
        "month": int(month),
        "partition": partition,
        "available": True,
        "num_rows": rows,
        "bytes": 1,
        "columns": [{"name": c, "type": "double"} for c in columns],
    }


def test_detects_an_added_column():
    recs = [
        _part("2019-01", ["a", "b"], 1000),
        _part("2019-02", ["a", "b", "congestion_surcharge"], 1000),
    ]
    schema = [c for c in tlc.detect_changes(recs) if c["kind"] == "schema"]
    assert len(schema) == 1
    assert schema[0]["added"] == ["congestion_surcharge"]
    assert schema[0]["dropped"] == []
    assert schema[0]["to_partition"] == "2019-02"


def test_detects_a_dropped_column():
    recs = [_part("2019-01", ["a", "b"], 1000), _part("2019-02", ["a"], 1000)]
    schema = [c for c in tlc.detect_changes(recs) if c["kind"] == "schema"]
    assert schema[0]["dropped"] == ["b"]


def test_detects_a_retyped_column():
    recs = [_part("2019-01", ["a"], 1000), _part("2019-02", ["a"], 1000)]
    recs[1]["columns"] = [{"name": "a", "type": "int64"}]
    schema = [c for c in tlc.detect_changes(recs) if c["kind"] == "schema"]
    assert schema[0]["retyped"] == [{"column": "a", "from": "double", "to": "int64"}]


def test_detects_a_volume_collapse():
    recs = [_part("2020-02", ["a"], 6_000_000), _part("2020-03", ["a"], 1_200_000)]
    vol = [c for c in tlc.detect_changes(recs) if c["kind"] == "volume"]
    assert len(vol) == 1
    assert vol[0]["ratio"] == pytest.approx(0.2)


def test_ordinary_month_variation_is_not_a_change():
    """February is shorter than January. That is not an incident."""
    recs = [_part("2019-01", ["a"], 1_000_000), _part("2019-02", ["a"], 900_000)]
    assert tlc.detect_changes(recs) == []


def test_unavailable_partitions_are_skipped():
    recs = [
        _part("2019-01", ["a"], 1000),
        {
            "dataset": "yellow",
            "year": 2019,
            "month": 2,
            "partition": "2019-02",
            "available": False,
        },
        _part("2019-03", ["a"], 1000),
    ]
    assert tlc.detect_changes(recs) == []


def test_datasets_do_not_bleed_into_each_other():
    """yellow and green have different schemas; comparing them is nonsense."""
    recs = [
        _part("2019-01", ["a", "b"], 1000, dataset="yellow"),
        _part("2019-02", ["x", "y"], 1000, dataset="green"),
    ]
    assert tlc.detect_changes(recs) == []


def test_partitions_are_compared_in_calendar_order():
    """Input order must not matter -- the sweep may interleave datasets."""
    recs = [
        _part("2019-03", ["a", "b", "c"], 1000),
        _part("2019-01", ["a"], 1000),
        _part("2019-02", ["a", "b"], 1000),
    ]
    schema = [c for c in tlc.detect_changes(recs) if c["kind"] == "schema"]
    assert [c["to_partition"] for c in schema] == ["2019-02", "2019-03"]
    assert schema[0]["added"] == ["b"]
    assert schema[1]["added"] == ["c"]
