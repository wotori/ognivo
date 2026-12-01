"""Verify two gateway soak logs against the same application and outage schedule."""

import argparse
from collections import Counter
from datetime import datetime, timedelta
import hashlib
import json
from math import ceil, isfinite
from pathlib import Path
import re
import sys

from bench_probe import read_image
from bench_soak import PATHS, count, flag, summarize


DURATION = 72 * 3600
OUTAGE_SIGNALS = {
    "ethernet": {"gap", "ethernet", "relay", "relay_failover", *(f"{p}/{e}" for p in PATHS for e in ("io", "timeout"))},
    "relay": {"relay", "relay_failover"},
}
IDENTITY = ("device", "hw_revision", "slot", "revision", "config")


def utc(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be a UTC string")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() != timedelta(0):
        raise ValueError("timestamp must be in UTC")
    return result


def seconds(value):
    if type(value) not in (int, float) or not isfinite(value) or value < 0:
        raise ValueError("invalid duration or latency")
    return value


def load_outages(path):
    plans = {1: [], 2: []}
    events = json.loads(path.read_text(encoding="utf-8")) if path else []
    if not isinstance(events, list) or any(not isinstance(event, dict) for event in events):
        raise ValueError("expected a JSON array of outage windows")
    for event in events:
        board = count(event["board"])
        begin, end = utc(event["from_utc"]), utc(event["to_utc"])
        kind = event["kind"]
        if board not in plans or kind not in OUTAGE_SIGNALS or begin >= end:
            raise ValueError("invalid planned outage")
        plans[board].append((begin, end, kind))
    for windows in plans.values():
        windows.sort()
        if any(previous[1] > current[0] for previous, current in zip(windows, windows[1:])):
            raise ValueError("planned outages overlap on one board")
    return plans


def read_records(source, digest):
    for line in source:
        digest.update(line)
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError("log contains a non-object record")
        yield record


class Observations:
    def __init__(self, plans):
        self.plans = plans
        self.expected = [Counter() for _ in plans]
        self.unexpected = Counter()
        self.latencies = {path: [] for path in PATHS}
        self.errors = {path: Counter() for path in PATHS}
        self.minimum_heap = self.position = self.uptime = None
        self.relay_offline = self.relay_changes = self.restarts = 0

    def record(self, instant, signal, *, anomaly=True):
        for index, (begin, end, kind) in enumerate(self.plans):
            if begin <= instant < end and signal in OUTAGE_SIGNALS[kind]:
                self.expected[index][signal] += 1
                return
        if anomaly:
            self.unexpected[signal] += 1

    def sample(self, instant, paths):
        if set(paths) != set(PATHS):
            raise ValueError("sample must contain HTTPS and both serial paths")
        for path, result in paths.items():
            if "error" in result:
                error = result["error"]
                if not re.fullmatch(r"io|timeout|invalid_response|tls_verification|http_\d{3}|modbus_[0-9a-f]{2}", error):
                    raise ValueError("invalid probe error")
                self.errors[path][error] += 1
                self.record(instant, f"{path}/{error}")
            else:
                self.latencies[path].append(seconds(result["latency_ms"]))
        diag = paths["https"]
        if "error" in diag:
            return
        for name, signal in (("ethernet_up", "ethernet"), ("time_trusted", "time"), ("relay_online", "relay")):
            if not flag(diag[name]):
                self.record(instant, signal)
        self.relay_offline += not diag["relay_online"]
        position = diag.get("relay_position")
        if position is not None:
            if not 1 <= count(position) <= 9:
                raise ValueError("invalid relay position")
            if self.position is not None and position != self.position:
                self.relay_changes += 1
                if position > self.position:
                    self.record(instant, "relay_failover", anomaly=False)
            self.position = position
        uptime = count(diag["uptime_ms"])
        if self.uptime is not None and uptime < self.uptime:
            self.restarts += 1
            self.record(instant, "restart")
        self.uptime = uptime
        heap = count(diag["minimum_internal_bytes"])
        self.minimum_heap = heap if self.minimum_heap is None else min(self.minimum_heap, heap)

    def summary(self):
        return {
            "paths": {path: summarize(path, self.latencies, self.errors) for path in PATHS},
            "minimum_internal_bytes": self.minimum_heap,
            "relay_offline_samples": self.relay_offline,
            "relay_position_changes": self.relay_changes,
            "uptime_decreases": self.restarts,
        }


def verify_log(path, image, plans, required_seconds):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        records = read_records(source, digest)
        start = next(records, {})
        if start.get("type") != "start" or start.get("format") != 1 or start.get("image") != image:
            raise ValueError("log has the wrong format or application image")
        identity = {key: start[key] for key in IDENTITY}
        if not all(re.fullmatch("[0-9a-f]{64}", identity[key]) for key in ("device", "config")):
            raise ValueError("invalid device or configuration fingerprint")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", identity["hw_revision"]) or identity["slot"] not in ("ota_0", "ota_1"):
            raise ValueError("invalid board revision or application slot")
        count(identity["revision"])
        started = utc(start["utc"])
        duration, interval = count(start["seconds"]), count(start["interval_seconds"])
        if not 1 <= interval <= duration <= DURATION:
            raise ValueError("invalid log interval or duration")
        if any(started > begin or end > started + timedelta(seconds=duration) for begin, end, _ in plans):
            raise ValueError("planned outage lies outside the log")
        scheduled = ceil(duration / interval)
        observations = Observations(plans)
        index = samples = 0
        summary = None
        for record in records:
            kind = record["type"]
            if kind == "summary":
                summary = record
                break
            if kind == "gap" and count(record["first_sample"]) == index:
                gap_end = index + count(record["skipped"])
                if not index < gap_end <= scheduled:
                    raise ValueError("invalid gap length")
                for missed in range(index, gap_end):
                    observations.record(started + timedelta(seconds=missed * interval), "gap")
                index = gap_end
            elif kind == "sample" and count(record["index"]) == index < scheduled:
                elapsed = seconds(record["elapsed_seconds"])
                # The recorder rounds its monotonic timestamps to milliseconds.
                if not index * interval - .001 <= elapsed <= min(duration, (index + 1) * interval) + .001:
                    raise ValueError("sample falls outside its scheduled interval")
                observations.sample(started + timedelta(seconds=elapsed), record["paths"])
                samples += 1
                index += 1
            else:
                raise ValueError("unexpected record or missing sample index")
        if summary is None or next(records, None) is not None:
            raise ValueError("log needs exactly one final summary")

    measured = observations.summary() | {"scheduled": scheduled, "samples": samples, "skipped": index - samples}
    if any(summary[key] != value for key, value in measured.items()):
        raise ValueError("summary disagrees with recorded samples and gaps")
    elapsed = seconds(summary["elapsed_seconds"])
    finished = utc(summary["utc"])
    if finished < started:
        raise ValueError("log ends before it starts")
    outcome = summary["outcome"]
    if outcome not in ("recorded", "interrupted", "bench_changed"):
        raise ValueError("invalid log outcome")
    if outcome == "recorded" and (index != scheduled or elapsed < duration):
        raise ValueError("recorded run did not finish its schedule")
    outages = [
        {"from_utc": begin.isoformat(), "to_utc": end.isoformat(), "kind": kind, "observations": dict(evidence)}
        for (begin, end, kind), evidence in zip(plans, observations.expected)
    ]
    return {
        **identity, **measured, "log_sha256": digest.hexdigest(), "started_at": started.isoformat(),
        "finished_at": finished.isoformat(), "seconds": duration, "interval_seconds": interval,
        "elapsed_seconds": elapsed, "outcome": outcome, "outages": outages,
        "unexpected": dict(observations.unexpected),
        "verified": (
            outcome == "recorded" and duration >= required_seconds and not observations.unexpected
            and all(result["ok"] for result in measured["paths"].values())
            and all(window.keys() - {"gap"} for window in observations.expected)
        ),
    }


def verify(paths, image, plans, required_seconds):
    boards = []
    for index, path in enumerate(paths, 1):
        try:
            boards.append(verify_log(path, image, plans[index], required_seconds))
        except (ValueError, TypeError, KeyError) as error:
            raise ValueError(f"board {index}: {error}") from error
    if boards[0]["device"] == boards[1]["device"]:
        raise ValueError("the two logs belong to the same gateway")
    return {
        "format": 1, "image": image, "required_seconds": required_seconds,
        "verified": all(board["verified"] for board in boards), "boards": boards,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs=2, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--outages", type=Path, help="JSON array of UTC outage windows")
    parser.add_argument("--seconds", type=int, default=DURATION, help="minimum duration for each board")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if not 1 <= args.seconds <= DURATION:
        parser.error("--seconds must be between 1 and 259200")
    try:
        report = verify(args.logs, read_image(args.image), load_outages(args.outages), args.seconds)
        with args.out.open("x") as output:
            json.dump(report, output, indent=2, allow_nan=False)
            output.write("\n")
        print(args.out)
        return 0 if report["verified"] else 1
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"Soak verification failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
