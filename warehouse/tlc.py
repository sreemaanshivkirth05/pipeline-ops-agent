"""Collect partition metadata for the NYC TLC trip-record dataset.

Why this exists
---------------
Every scenario in ``warehouse/failures.py`` and ``warehouse/holdout.py`` was
written by hand, which means every one of them encodes an assumption about what
a broken pipeline looks like. A planner can score well on those and still be
useless, because the scenarios and the planner share an author.

The TLC dataset is the opposite: it is a real, public, monthly-partitioned
dataset that has been published since 2009 by people who had never heard of
this project. Its schema really did change, on dates nobody here chose, and its
volumes really did collapse in March 2020. Scenarios derived from it are the
closest thing to an unseen distribution this project can get.

Why only the footer
-------------------
A single month of yellow-taxi data is roughly 50MB and there are over 180
months, so mirroring the dataset to read its schema would mean moving several
gigabytes to extract a few kilobytes of column names.

A Parquet file stores its schema and row counts in a footer at the *end* of the
file, laid out as::

    [ ...row groups... ][ FileMetaData ][ footer length: 4 bytes ][ "PAR1" ]

So the schema can be read with two small HTTP range requests: one for the last
8 bytes to learn the footer length, one for the footer itself. That is what
``HTTPRangeFile`` does -- it presents a seekable file-like object to pyarrow and
only fetches the byte ranges pyarrow actually asks for. Reading metadata for a
50MB file costs about 20KB.

This is also why the output is committed to the repo: the fetch happens once,
and the eval then runs offline like every other split.

Usage
-----
    python -m warehouse.tlc --fetch          # network, writes data/tlc_partitions.json
    python -m warehouse.tlc --summary        # offline, describes what was collected
"""

from __future__ import annotations

import argparse
import concurrent.futures
import io
import itertools
import json
import pathlib
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
PARTITIONS_PATH = DATA_DIR / "tlc_partitions.json"

CDN = "https://d37ci6vzurychx.cloudfront.net/trip-data"
USER_AGENT = "pipeline-ops-agent/0.1 (+https://github.com/sreemaanshivkirth05/pipeline-ops-agent)"

# TLC publishes several services. Yellow and green go back furthest and carry
# the schema changes worth testing against; fhv is included because its schema
# is the most volatile of the three.
DATASETS = ("yellow", "green", "fhv")

PARQUET_MAGIC = b"PAR1"
FOOTER_LENGTH_BYTES = 4
# Read a generous tail in one request. Footers for these files run a few KB;
# grabbing 64KB up front usually means pyarrow never asks for a second range.
TAIL_READ = 64 * 1024


class RangeNotSupported(RuntimeError):
    """The server ignored a Range header and sent the whole file."""


class HTTPRangeFile(io.RawIOBase):
    """A read-only seekable file backed by HTTP range requests.

    Only the ranges actually read are fetched. Reads are served from a cached
    tail when they fall inside it, which keeps footer parsing to one request.
    """

    def __init__(self, url: str, timeout: float = 30.0):
        self.url = url
        self.timeout = timeout
        self._pos = 0
        self._size: int | None = None
        self._tail: bytes = b""
        self._tail_start: int = 0
        self.requests = 0

    # -- plumbing -------------------------------------------------------

    def _request(self, headers: dict[str, str]) -> tuple[bytes, dict]:
        req = urllib.request.Request(
            self.url, headers={"User-Agent": USER_AGENT, **headers}
        )
        self.requests += 1
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return resp.read(), dict(resp.headers)

    @property
    def size(self) -> int:
        if self._size is None:
            # A range request doubles as a size probe: Content-Range carries the
            # total. HEAD would also work but some CDNs cache it separately.
            body, headers = self._request({"Range": f"bytes=-{TAIL_READ}"})
            content_range = headers.get("Content-Range", "")
            if "/" not in content_range:
                raise RangeNotSupported(
                    f"{self.url} ignored Range (no Content-Range header); "
                    f"got {len(body)} bytes"
                )
            self._size = int(content_range.rsplit("/", 1)[1])
            self._tail = body
            self._tail_start = self._size - len(body)
        return self._size

    # -- file protocol --------------------------------------------------

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            self._pos = offset
        elif whence == io.SEEK_CUR:
            self._pos += offset
        elif whence == io.SEEK_END:
            self._pos = self.size + offset
        else:
            raise ValueError(f"bad whence: {whence}")
        return self._pos

    def read(self, n: int = -1) -> bytes:
        size = self.size
        if n < 0:
            n = size - self._pos
        start, end = self._pos, min(self._pos + n, size)
        if start >= end:
            return b""

        if self._tail and start >= self._tail_start and end <= size:
            lo = start - self._tail_start
            chunk = self._tail[lo : lo + (end - start)]
        else:
            chunk, _ = self._request({"Range": f"bytes={start}-{end - 1}"})

        self._pos = start + len(chunk)
        return chunk

    def readinto(self, b) -> int:  # pyarrow uses this path
        chunk = self.read(len(b))
        b[: len(chunk)] = chunk
        return len(chunk)


def partition_url(dataset: str, year: int, month: int) -> str:
    return f"{CDN}/{dataset}_tripdata_{year:04d}-{month:02d}.parquet"


def read_partition_metadata(dataset: str, year: int, month: int) -> dict:
    """Read one partition's schema and row count without downloading it."""
    import pyarrow.parquet as pq

    url = partition_url(dataset, year, month)
    record: dict = {
        "dataset": dataset,
        "year": year,
        "month": month,
        "partition": f"{year:04d}-{month:02d}",
        "url": url,
    }

    handle = HTTPRangeFile(url)
    try:
        pf = pq.ParquetFile(handle)
    except urllib.error.HTTPError as exc:
        # A missing month is itself a finding: TLC publishes on a lag and has
        # gaps. Record it rather than failing the whole sweep.
        record.update(available=False, error=f"HTTP {exc.code}")
        return record
    except (urllib.error.URLError, RangeNotSupported, OSError) as exc:
        record.update(available=False, error=str(exc)[:200])
        return record

    schema = pf.schema_arrow
    meta = pf.metadata
    record.update(
        available=True,
        bytes=handle.size,
        range_requests=handle.requests,
        num_rows=meta.num_rows,
        num_row_groups=meta.num_row_groups,
        created_by=meta.created_by,
        columns=[{"name": f.name, "type": str(f.type)} for f in schema],
    )
    return record


def fetch(
    datasets=DATASETS,
    start_year=2019,
    end_year=2025,
    limit=None,
    workers=8,
) -> list[dict]:
    """Sweep partitions and collect their metadata.

    The default window starts at 2019 because that is where the congestion
    surcharge appears, and the window has to include the pre-change months for
    a schema change to be detectable at all.

    Each partition costs one round trip and almost no compute, so the sweep is
    latency-bound: serially it is ~3s per partition, which is over ten minutes
    for the default window. The fetches are independent, so they run on a small
    thread pool. ``workers`` is kept deliberately low -- this is someone else's
    public CDN, and the job is metadata collection, not a load test.
    """
    targets = [
        (dataset, year, month)
        for dataset in datasets
        for year in range(start_year, end_year + 1)
        for month in range(1, 13)
    ]
    if limit is not None:
        targets = targets[:limit]

    records: list[dict] = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(read_partition_metadata, d, y, m): (d, y, m)
            for d, y, m in targets
        }
        for future in concurrent.futures.as_completed(futures):
            dataset, year, month = futures[future]
            try:
                rec = future.result()
            except Exception as exc:
                rec = {
                    "dataset": dataset,
                    "year": year,
                    "month": month,
                    "partition": f"{year:04d}-{month:02d}",
                    "available": False,
                    "error": f"{type(exc).__name__}: {exc}"[:200],
                }
            records.append(rec)
            done += 1
            mark = "ok " if rec.get("available") else "-- "
            detail = (
                f"{rec['num_rows']:>12,} rows  {len(rec['columns']):>2} cols"
                if rec.get("available")
                else rec.get("error", "")
            )
            print(
                f"  [{done:>3}/{len(targets)}] {mark}{dataset:7s} {rec['partition']}  {detail}",
                flush=True,
            )

    # as_completed yields in finishing order; restore a deterministic order so
    # the committed JSON does not churn between runs.
    records.sort(key=lambda r: (r["dataset"], r["year"], r["month"]))
    return records


def detect_changes(records: list[dict]) -> list[dict]:
    """Find schema and volume transitions between consecutive partitions.

    These are candidate scenarios: every one is a real event with a real date,
    which is the entire point of this split.
    """
    changes: list[dict] = []
    by_dataset: dict[str, list[dict]] = {}
    for r in records:
        if r.get("available"):
            by_dataset.setdefault(r["dataset"], []).append(r)

    for dataset, rows in by_dataset.items():
        rows.sort(key=lambda r: (r["year"], r["month"]))
        for prev, cur in itertools.pairwise(rows):
            prev_cols = {c["name"] for c in prev["columns"]}
            cur_cols = {c["name"] for c in cur["columns"]}
            added, dropped = cur_cols - prev_cols, prev_cols - cur_cols

            prev_types = {c["name"]: c["type"] for c in prev["columns"]}
            retyped = [
                {"column": c["name"], "from": prev_types[c["name"]], "to": c["type"]}
                for c in cur["columns"]
                if c["name"] in prev_types and prev_types[c["name"]] != c["type"]
            ]

            if added or dropped or retyped:
                changes.append(
                    {
                        "kind": "schema",
                        "dataset": dataset,
                        "from_partition": prev["partition"],
                        "to_partition": cur["partition"],
                        "added": sorted(added),
                        "dropped": sorted(dropped),
                        "retyped": retyped,
                    }
                )

            if prev["num_rows"] > 0:
                ratio = cur["num_rows"] / prev["num_rows"]
                # 40% in either direction. Month-length effects are ~10%, so
                # this only catches events, not February.
                if ratio < 0.6 or ratio > 1.4:
                    changes.append(
                        {
                            "kind": "volume",
                            "dataset": dataset,
                            "from_partition": prev["partition"],
                            "to_partition": cur["partition"],
                            "from_rows": prev["num_rows"],
                            "to_rows": cur["num_rows"],
                            "ratio": round(ratio, 4),
                        }
                    )
    return changes


def write(records: list[dict]) -> pathlib.Path:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    changes = detect_changes(records)
    payload = {
        "source": "NYC TLC trip record data",
        "source_url": "https://www.nyc.gov/site/tlc/about/tlc-trip-record-data.page",
        "cdn": CDN,
        "note": (
            "Collected via HTTP range requests against each file's Parquet "
            "footer; no trip data was downloaded."
        ),
        "partitions": records,
        "changes": changes,
    }
    PARTITIONS_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return PARTITIONS_PATH


def load() -> dict:
    if not PARTITIONS_PATH.exists():
        raise SystemExit(
            f"{PARTITIONS_PATH} not found. Collect it once with:\n"
            f"  python -m warehouse.tlc --fetch"
        )
    return json.loads(PARTITIONS_PATH.read_text(encoding="utf-8"))


def summarise() -> None:
    data = load()
    parts = data["partitions"]
    ok = [p for p in parts if p.get("available")]
    print(f"partitions : {len(ok)} available of {len(parts)} probed")
    if ok:
        total_bytes = sum(p["bytes"] for p in ok)
        fetched = sum(p.get("range_requests", 0) for p in ok)
        print(
            f"             {total_bytes / 1e9:.1f} GB of files, read with {fetched} range requests"
        )
        print(f"             {sum(p['num_rows'] for p in ok):,} rows described")
    print(f"\nchanges    : {len(data['changes'])} candidate events")
    for c in data["changes"][:40]:
        if c["kind"] == "schema":
            bits = []
            if c["added"]:
                bits.append(f"+{','.join(c['added'])}")
            if c["dropped"]:
                bits.append(f"-{','.join(c['dropped'])}")
            if c["retyped"]:
                bits.append(f"~{','.join(r['column'] for r in c['retyped'])}")
            print(f"  schema  {c['dataset']:7s} {c['to_partition']}  {' '.join(bits)}")
        else:
            print(
                f"  volume  {c['dataset']:7s} {c['to_partition']}  "
                f"{c['from_rows']:,} -> {c['to_rows']:,}  ({c['ratio']:.2f}x)"
            )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--fetch", action="store_true", help="collect metadata over the network"
    )
    ap.add_argument(
        "--summary", action="store_true", help="describe collected metadata"
    )
    ap.add_argument("--start-year", type=int, default=2019)
    ap.add_argument("--end-year", type=int, default=2025)
    ap.add_argument("--datasets", nargs="+", default=list(DATASETS))
    ap.add_argument("--limit", type=int, default=None, help="stop after N partitions")
    ap.add_argument("--workers", type=int, default=8, help="concurrent footer fetches")
    args = ap.parse_args()

    if args.fetch:
        records = fetch(
            args.datasets, args.start_year, args.end_year, args.limit, args.workers
        )
        path = write(records)
        ok = sum(1 for r in records if r.get("available"))
        print(f"\nwrote {path.relative_to(ROOT)}: {ok}/{len(records)} partitions")
        summarise()
    elif args.summary:
        summarise()
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
