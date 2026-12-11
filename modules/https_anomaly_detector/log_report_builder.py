#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
Create a local HTML report from https_anomaly_detector.log.

Usage:
  python3 modules/https_anomaly_detector/log_report_builder.py \
    --log output/.../https_anomaly_detector.log \
    --out output/.../https_anomaly_detector_report.html
"""

from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
LOG_RE = re.compile(
    r"^(?P<wall>\S+)\s+traffic_ts=(?P<traffic>\S+)\s+.*?\[(?P<event>[^\]]+)\]\s+"
    r"(?P<msg>.*?)\s+metrics=(?P<metrics>\{.*\})$"
)


@dataclass
class DetectorLogEvent:
    """
    One line of https_anomaly_detector.log: when it was written, the time of
    the traffic, the event type, the message and its metrics.

    Why we need it:
        - the log is colored text, the charts and tables need the values of
          every line separately.

    How we use it:
        - parse_log() creates one per line and sorts them by traffic time.
          lines without a traffic time have None in event_ts and go last.
        - build_html() makes the report out of them. run it by hand:
          python3 modules/https_anomaly_detector/log_report_builder.py
          --log <the log> --out <report.html>
        - it doesn't use any db.
    """

    wall_iso: str
    traffic_ts: Optional[float]
    event_type: str
    message: str
    metrics: Dict[str, Any]
    event_ts: Optional[float]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate HTML visual analysis for HTTPS AD operational log."
    )
    parser.add_argument(
        "--log",
        required=True,
        help="Path to https_anomaly_detector.log",
    )
    parser.add_argument(
        "--out",
        default="https_anomaly_detector_report.html",
        help="Output HTML path",
    )
    return parser.parse_args()


def parse_iso_to_ts(iso_str: str) -> float:
    return datetime.fromisoformat(iso_str.replace("Z", "+00:00")).timestamp()


def parse_log(log_path: Path) -> List[DetectorLogEvent]:
    events: List[DetectorLogEvent] = []
    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = ANSI_RE.sub("", raw_line.strip())
            if not line:
                continue
            m = LOG_RE.match(line)
            if not m:
                continue
            wall_iso = m.group("wall")
            traffic_raw = m.group("traffic")
            event_type = m.group("event")
            message = m.group("msg")
            try:
                metrics = json.loads(m.group("metrics"))
            except json.JSONDecodeError:
                metrics = {"parse_error": True}

            traffic_ts: Optional[float]
            if traffic_raw == "n/a":
                traffic_ts = None
            else:
                try:
                    # traffic_ts in module logs is expected as ISO timestamp.
                    traffic_ts = parse_iso_to_ts(traffic_raw)
                except Exception:
                    try:
                        traffic_ts = float(traffic_raw)
                    except Exception:
                        traffic_ts = None

            event_ts = traffic_ts
            events.append(
                DetectorLogEvent(
                    wall_iso=wall_iso,
                    traffic_ts=traffic_ts,
                    event_type=event_type,
                    message=message,
                    metrics=metrics,
                    event_ts=event_ts,
                )
            )
    return sorted(
        events,
        key=lambda e: (
            e.event_ts is None,
            e.event_ts if e.event_ts is not None else 0.0,
        ),
    )


def to_human_ts(ts: float) -> str:
    return (
        datetime.fromtimestamp(ts, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def bin_events(
    events: List[DetectorLogEvent], n_bins: int = 40
) -> Dict[str, Any]:
    timed_events = [e for e in events if e.event_ts is not None]
    if not timed_events:
        return {"bins": [], "series": {}}
    min_ts = float(timed_events[0].event_ts)
    max_ts = float(timed_events[-1].event_ts)
    if max_ts <= min_ts:
        max_ts = min_ts + 1
    n_bins = max(8, min(n_bins, 120))
    width = (max_ts - min_ts) / n_bins
    if width <= 0:
        width = 1.0

    labels = []
    for i in range(n_bins):
        center = min_ts + (i + 0.5) * width
        labels.append(to_human_ts(center))

    series: Dict[str, List[int]] = defaultdict(lambda: [0] * n_bins)
    for e in timed_events:
        event_ts = float(e.event_ts)
        idx = int((event_ts - min_ts) / width)
        idx = max(0, min(idx, n_bins - 1))
        series["all_events"][idx] += 1
        series[e.event_type][idx] += 1
        if e.event_type in ("flow_detection", "hourly_detection"):
            conf = str(e.metrics.get("confidence", "unknown"))
            series[f"detection_{conf}"][idx] += 1
            series["detections_total"][idx] += 1
    return {
        "bins": labels,
        "series": dict(series),
        "min_ts": min_ts,
        "max_ts": max_ts,
        "width": width,
        "n_bins": n_bins,
    }


def _format_num(v: float) -> str:
    if abs(v - round(v)) < 1e-9:
        return str(int(round(v)))
    return f"{v:.3f}"


def _marker_bins_from_series(values: List[int]) -> List[int]:
    return [i for i, c in enumerate(values) if c > 0]


def update_transition_timestamps(
    events: List[DetectorLogEvent], event_types: List[str]
) -> Dict[str, List[float]]:
    """
    Return hour-level timestamps for selected event types.
    One marker is emitted per (hour, event_type).
    """
    allowed = set(event_types)
    out: Dict[str, List[float]] = {e: [] for e in event_types}
    seen_hour_mode = set()
    for e in events:
        if e.event_ts is None or e.event_type not in allowed:
            continue
        ts = int(float(e.event_ts))
        hour_start = ts - (ts % 3600)
        # dedupe per (hour, mode)
        key = (hour_start, e.event_type)
        if key in seen_hour_mode:
            continue
        seen_hour_mode.add(key)
        out[e.event_type].append(float(hour_start))
    return out


def build_hourly_feature_series(
    events: List[DetectorLogEvent], bins: Dict[str, Any]
) -> Dict[str, List[float]]:
    n_bins = int(bins.get("n_bins", 0))
    if n_bins <= 0:
        return {}
    min_ts = float(bins["min_ts"])
    width = float(bins["width"])
    feature_sums: Dict[str, List[float]] = defaultdict(lambda: [0.0] * n_bins)
    feature_counts: Dict[str, List[int]] = defaultdict(lambda: [0] * n_bins)

    for e in events:
        if e.event_type != "hour_close":
            continue
        if e.event_ts is None:
            continue
        features = e.metrics.get("features")
        if not isinstance(features, dict):
            continue
        idx = int((float(e.event_ts) - min_ts) / width)
        idx = max(0, min(idx, n_bins - 1))
        for name, raw_val in features.items():
            try:
                val = float(raw_val)
            except (TypeError, ValueError):
                continue
            feature_sums[str(name)][idx] += val
            feature_counts[str(name)][idx] += 1

    out: Dict[str, List[float]] = {}
    for name, sums in feature_sums.items():
        counts = feature_counts[name]
        vals = []
        for i, total in enumerate(sums):
            c = counts[i]
            vals.append(total / c if c > 0 else 0.0)
        out[name] = vals
    return out


def build_confidence_score_series(
    events: List[DetectorLogEvent], bins: Dict[str, Any]
) -> Dict[str, List[float]]:
    n_bins = int(bins.get("n_bins", 0))
    if n_bins <= 0:
        return {}
    min_ts = float(bins["min_ts"])
    width = float(bins["width"])
    score_sum = [0.0] * n_bins
    score_max = [0.0] * n_bins
    count = [0] * n_bins

    for e in events:
        if e.event_type not in ("flow_detection", "hourly_detection"):
            continue
        if e.event_ts is None:
            continue
        raw = e.metrics.get("confidence_score")
        try:
            score = float(raw)
        except (TypeError, ValueError):
            continue
        idx = int((float(e.event_ts) - min_ts) / width)
        idx = max(0, min(idx, n_bins - 1))
        score_sum[idx] += score
        score_max[idx] = max(score_max[idx], score)
        count[idx] += 1

    score_avg = [
        (score_sum[i] / count[i]) if count[i] > 0 else 0.0
        for i in range(n_bins)
    ]
    return {
        "confidence_avg": score_avg,
        "confidence_max": score_max,
        "detections_in_bin": [float(v) for v in count],
    }


def get_config_training_hours(events: List[DetectorLogEvent]) -> int:
    for e in events:
        if e.event_type != "module_start":
            continue
        raw = e.metrics.get("training_hours")
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            continue
    return 0


def detect_training_window(events: List[DetectorLogEvent]) -> Dict[str, Any]:
    training_ts = sorted(
        float(e.event_ts)
        for e in events
        if e.event_type == "training_fit" and e.event_ts is not None
    )
    if not training_ts:
        return {
            "has_training": False,
            "start_ts": None,
            "end_ts": None,
            "hours": 0,
        }

    configured_training_hours = get_config_training_hours(events)
    # training_fit is logged each time a training hour closes.
    # Plot a fixed-width training window that matches configuration, not
    # the span between first/last training_fit across different hosts.
    start_ts = training_ts[0]
    if configured_training_hours > 0:
        end_ts = start_ts + float(configured_training_hours) * 3600.0
        hours = configured_training_hours
    else:
        end_ts = training_ts[-1] + 3600.0
        hours = len(training_ts)
    return {
        "has_training": True,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "hours": hours,
    }


def svg_polyline_chart(
    title: str,
    x_labels: List[str],
    series_map: Dict[str, List[float]],
    colors: Dict[str, str],
    x_min_ts: Optional[float] = None,
    x_max_ts: Optional[float] = None,
    training_start_ts: Optional[float] = None,
    training_end_ts: Optional[float] = None,
    drift_marker_ts: Optional[List[float]] = None,
    suspicious_marker_ts: Optional[List[float]] = None,
    baseline_marker_ts: Optional[List[float]] = None,
    training_fit_marker_ts: Optional[List[float]] = None,
    width: int = 1100,
    height: int = 320,
) -> str:
    if not x_labels:
        return f"<h3>{escape(title)}</h3><p>No data.</p>"
    chart_id = f"chart_{uuid4().hex[:8]}"

    legend_items = []
    for name in series_map.keys():
        legend_items.append(("series", name))
    legend_items.extend(
        [
            ("baseline", "baseline_update"),
            ("drift", "drift_update"),
            ("suspicious", "suspicious_update"),
            ("training_fit", "training_fit"),
            ("training", "training_period"),
        ]
    )
    legend_item_w = 190
    legend_row_h = 18

    margin_left = 60
    margin_right = 20
    usable_w_for_legend = width - margin_left - margin_right
    legend_cols = max(1, usable_w_for_legend // legend_item_w)
    legend_rows = (len(legend_items) + legend_cols - 1) // legend_cols
    margin_top = 30 + legend_rows * legend_row_h + 8
    margin_bottom = 70
    plot_w = width - margin_left - margin_right
    plot_h = height - margin_top - margin_bottom

    max_y = 1
    for vals in series_map.values():
        max_y = max(max_y, max(vals) if vals else 0)
    y_top = int(math.ceil(max_y * 1.1))
    if y_top < 1:
        y_top = 1

    def x_at(i: int) -> float:
        if len(x_labels) == 1:
            return margin_left + plot_w / 2
        return margin_left + (i / (len(x_labels) - 1)) * plot_w

    def y_at(v: float) -> float:
        return margin_top + plot_h - (v / y_top) * plot_h

    def x_at_ts(ts: float) -> float:
        if x_min_ts is None or x_max_ts is None or x_max_ts <= x_min_ts:
            return margin_left
        ratio = (float(ts) - x_min_ts) / (x_max_ts - x_min_ts)
        ratio = max(0.0, min(1.0, ratio))
        return margin_left + ratio * plot_w

    def x_bounds(i: int) -> tuple[float, float]:
        if len(x_labels) == 1:
            return margin_left, margin_left + plot_w
        if i == 0:
            return margin_left, (x_at(0) + x_at(1)) / 2.0
        if i == len(x_labels) - 1:
            return (x_at(i - 1) + x_at(i)) / 2.0, margin_left + plot_w
        return (x_at(i - 1) + x_at(i)) / 2.0, (x_at(i) + x_at(i + 1)) / 2.0

    lines = []
    if (
        training_start_ts is not None
        and training_end_ts is not None
        and x_min_ts is not None
        and x_max_ts is not None
        and training_start_ts < training_end_ts
    ):
        left = x_at_ts(training_start_ts)
        right = x_at_ts(training_end_ts)
        lines.append(
            f'<rect x="{left:.1f}" y="{margin_top}" width="{max(1.0, right-left):.1f}" '
            f'height="{plot_h:.1f}" fill="#93c5fd" fill-opacity="0.16">'
            f"<title>Benign training period</title>"
            f"</rect>"
        )

    # grid and axes
    for k in range(6):
        yv = y_top * (k / 5.0)
        yy = y_at(yv)
        lines.append(
            f'<line x1="{margin_left}" y1="{yy:.1f}" x2="{margin_left+plot_w}" '
            f'y2="{yy:.1f}" stroke="#e5e7eb" stroke-width="1" />'
        )
        lines.append(
            f'<text x="{margin_left-8}" y="{yy+4:.1f}" text-anchor="end" '
            f'font-size="11" fill="#6b7280">{escape(_format_num(yv))}</text>'
        )
    lines.append(
        f'<line x1="{margin_left}" y1="{margin_top+plot_h}" x2="{margin_left+plot_w}" '
        f'y2="{margin_top+plot_h}" stroke="#374151" stroke-width="1.2" />'
    )
    lines.append(
        f'<line x1="{margin_left}" y1="{margin_top}" x2="{margin_left}" '
        f'y2="{margin_top+plot_h}" stroke="#374151" stroke-width="1.2" />'
    )

    # x labels (sampled)
    ticks = min(8, len(x_labels))
    for k in range(ticks):
        idx = int(k * (len(x_labels) - 1) / max(1, ticks - 1))
        xx = x_at(idx)
        lbl = x_labels[idx][11:16] if "T" in x_labels[idx] else x_labels[idx]
        lines.append(
            f'<line x1="{xx:.1f}" y1="{margin_top+plot_h}" x2="{xx:.1f}" '
            f'y2="{margin_top+plot_h+5}" stroke="#374151" stroke-width="1" />'
        )
        lines.append(
            f'<text x="{xx:.1f}" y="{margin_top+plot_h+20}" text-anchor="middle" '
            f'font-size="11" fill="#6b7280">{escape(lbl)}</text>'
        )

    drift_marker_ts = drift_marker_ts or []
    suspicious_marker_ts = suspicious_marker_ts or []
    baseline_marker_ts = baseline_marker_ts or []
    training_fit_marker_ts = training_fit_marker_ts or []
    for ts in baseline_marker_ts:
        xx = x_at_ts(ts)
        lines.append(
            f'<line x1="{xx:.1f}" y1="{margin_top}" x2="{xx:.1f}" y2="{margin_top+plot_h}" '
            f'stroke="#1e40af" stroke-width="2.0" stroke-dasharray="2,4" opacity="0.95">'
            f"<title>baseline_update at {escape(to_human_ts(ts))}</title>"
            f"</line>"
        )
    for ts in training_fit_marker_ts:
        xx = x_at_ts(ts)
        lines.append(
            f'<line x1="{xx:.1f}" y1="{margin_top}" x2="{xx:.1f}" y2="{margin_top+plot_h}" '
            f'stroke="#0f766e" stroke-width="1.8" stroke-dasharray="5,4" opacity="0.95">'
            f"<title>training_fit at {escape(to_human_ts(ts))}</title>"
            f"</line>"
        )
    for ts in drift_marker_ts:
        xx = x_at_ts(ts)
        lines.append(
            f'<line x1="{xx:.1f}" y1="{margin_top}" x2="{xx:.1f}" y2="{margin_top+plot_h}" '
            f'stroke="#16a34a" stroke-width="1.6" stroke-dasharray="5,3">'
            f"<title>drift_update at {escape(to_human_ts(ts))}</title>"
            f"</line>"
        )
    for ts in suspicious_marker_ts:
        xx = x_at_ts(ts)
        lines.append(
            f'<line x1="{xx:.1f}" y1="{margin_top}" x2="{xx:.1f}" y2="{margin_top+plot_h}" '
            f'stroke="#dc2626" stroke-width="1.6" stroke-dasharray="2,3">'
            f"<title>suspicious_update at {escape(to_human_ts(ts))}</title>"
            f"</line>"
        )

    # Hover bands: moving the mouse over the plot shows values for the
    # nearest time-bin (all plotted series).
    for idx in range(len(x_labels)):
        left, right = x_bounds(idx)

        tooltip_lines = [f"time={x_labels[idx]}"]
        for name, vals in series_map.items():
            value = vals[idx] if idx < len(vals) else 0
            tooltip_lines.append(f"{name}={_format_num(float(value))}")
        tooltip = "\n".join(tooltip_lines)

        lines.append(
            f'<rect x="{left:.1f}" y="{margin_top:.1f}" '
            f'width="{max(0.5, right-left):.1f}" height="{plot_h:.1f}" '
            f'fill="#000000" fill-opacity="0" stroke="none">'
            f"<title>{escape(tooltip)}</title>"
            f"</rect>"
        )

    # series polylines + hoverable points
    for name, vals in series_map.items():
        pts = " ".join(
            f"{x_at(j):.1f},{y_at(v):.1f}" for j, v in enumerate(vals)
        )
        color = colors.get(name, "#2563eb")
        lines.append(
            f'<polyline points="{pts}" fill="none" stroke="{color}" '
            f'stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />'
        )
        # Add point markers so hovering shows exact bin/value.
        for j, v in enumerate(vals):
            xx = x_at(j)
            yy = y_at(v)
            ts_label = x_labels[j]
            lines.append(
                f'<circle cx="{xx:.1f}" cy="{yy:.1f}" r="3.2" '
                f'fill="{color}" fill-opacity="0.35" stroke="{color}" stroke-width="1">'
                f"<title>{escape(name)} | time={escape(ts_label)} | value={escape(_format_num(float(v)))}</title>"
                f"</circle>"
            )

    legend_start_x = margin_left
    legend_start_y = 14

    for i, (kind, name) in enumerate(legend_items):
        row = i // legend_cols
        col = i % legend_cols
        lx = legend_start_x + col * legend_item_w
        ly = legend_start_y + row * legend_row_h
        if kind == "series":
            color = colors.get(name, "#2563eb")
            lines.append(
                f'<rect x="{lx}" y="{ly-9}" width="14" height="4" fill="{color}" />'
            )
            label = name
        elif kind == "baseline":
            lines.append(
                f'<line x1="{lx}" y1="{ly-8}" x2="{lx+14}" y2="{ly-8}" '
                f'stroke="#1e40af" stroke-width="2.0" stroke-dasharray="2,4" />'
            )
            label = name
        elif kind == "drift":
            lines.append(
                f'<line x1="{lx}" y1="{ly-8}" x2="{lx+14}" y2="{ly-8}" '
                f'stroke="#16a34a" stroke-width="1.6" stroke-dasharray="5,3" />'
            )
            label = name
        elif kind == "suspicious":
            lines.append(
                f'<line x1="{lx}" y1="{ly-8}" x2="{lx+14}" y2="{ly-8}" '
                f'stroke="#dc2626" stroke-width="1.6" stroke-dasharray="2,3" />'
            )
            label = name
        elif kind == "training_fit":
            lines.append(
                f'<line x1="{lx}" y1="{ly-8}" x2="{lx+14}" y2="{ly-8}" '
                f'stroke="#0f766e" stroke-width="1.8" stroke-dasharray="5,4" />'
            )
            label = name
        else:
            lines.append(
                f'<rect x="{lx}" y="{ly-12}" width="14" height="8" '
                f'fill="#93c5fd" fill-opacity="0.35" />'
            )
            label = "training_period"
        lines.append(
            f'<text x="{lx+20}" y="{ly-5}" font-size="12" fill="#374151">{escape(label)}</text>'
        )

    svg = (
        f"<h3>{escape(title)}</h3>"
        f'<svg id="{chart_id}" class="ad-chart" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'xmlns="http://www.w3.org/2000/svg" role="img">'
        + "".join(lines)
        + "</svg>"
        + '<div class="small chart-controls">Use mouse wheel to zoom, drag to pan, Shift+drag to zoom X, double-click to reset.</div>'
    )
    return svg


def host_anomaly_rows(events: List[DetectorLogEvent]) -> List[tuple]:
    host_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "total": 0,
            "flow": 0,
            "hourly": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "top_reason": "",
            "reason_count": 0,
            "reason_ctr": Counter(),
        }
    )
    for e in events:
        if e.event_type not in ("flow_detection", "hourly_detection"):
            continue
        profile = str(e.metrics.get("profileid") or "unknown")
        s = host_stats[profile]
        s["total"] += 1
        if e.event_type == "flow_detection":
            s["flow"] += 1
            reasons = e.metrics.get("flow_anomalies", [])
        else:
            s["hourly"] += 1
            reasons = e.metrics.get("anomalies", [])
        conf = str(e.metrics.get("confidence", "")).lower()
        if conf in ("high", "medium", "low"):
            s[conf] += 1
        for r in reasons:
            s["reason_ctr"][str(r.get("feature", "unknown"))] += 1

    sortable_rows: List[tuple] = []
    for profile, s in host_stats.items():
        if s["reason_ctr"]:
            top_reason, reason_count = s["reason_ctr"].most_common(1)[0]
        else:
            top_reason, reason_count = "n/a", 0
        sortable_rows.append(
            (
                s["total"],
                (
                    profile,
                    f"total={s['total']}, flow={s['flow']}, hourly={s['hourly']}, "
                    f"high={s['high']}, medium={s['medium']}, low={s['low']}, "
                    f"top_reason={top_reason} ({reason_count})",
                ),
            )
        )
    sortable_rows.sort(key=lambda item: item[0], reverse=True)
    rows = [item[1] for item in sortable_rows]
    return rows


def summarize(events: List[DetectorLogEvent]) -> Dict[str, Any]:
    summary: Dict[str, Any] = {}
    summary["total_events"] = len(events)
    event_counts = Counter(e.event_type for e in events)
    summary["event_counts"] = event_counts

    detections = [
        e
        for e in events
        if e.event_type in ("flow_detection", "hourly_detection")
    ]
    summary["detections"] = len(detections)
    summary["confidence_counts"] = Counter(
        str(e.metrics.get("confidence", "unknown")) for e in detections
    )

    profile_counts = Counter(
        e.metrics.get("profileid")
        for e in detections
        if e.metrics.get("profileid")
    )
    summary["top_profiles"] = profile_counts.most_common(10)

    reason_counts = Counter()
    hourly_scores = []
    for e in detections:
        if e.event_type == "flow_detection":
            for r in e.metrics.get("flow_anomalies", []):
                reason_counts[str(r.get("feature", "unknown"))] += 1
        else:
            for r in e.metrics.get("anomalies", []):
                reason_counts[str(r.get("feature", "unknown"))] += 1
            if "anomaly_score" in e.metrics:
                try:
                    hourly_scores.append(float(e.metrics["anomaly_score"]))
                except Exception:
                    pass
    summary["top_reasons"] = reason_counts.most_common(12)
    summary["max_hourly_score"] = max(hourly_scores) if hourly_scores else 0.0
    summary["avg_hourly_score"] = (
        sum(hourly_scores) / len(hourly_scores) if hourly_scores else 0.0
    )

    training = detect_training_window(events)
    summary["training"] = training

    timed_events = [e for e in events if e.event_ts is not None]
    if timed_events:
        summary["start"] = to_human_ts(float(timed_events[0].event_ts))
        summary["end"] = to_human_ts(float(timed_events[-1].event_ts))
    else:
        summary["start"] = "n/a"
        summary["end"] = "n/a"
    return summary


def narrative(summary: Dict[str, Any]) -> List[str]:
    bullets = []
    bullets.append(
        f"Observed {summary['total_events']} module events from {summary['start']} to {summary['end']}."
    )
    bullets.append(
        f"Detected {summary['detections']} anomalies "
        f"(confidence: {dict(summary['confidence_counts'])})."
    )
    if summary["top_profiles"]:
        p, n = summary["top_profiles"][0]
        bullets.append(
            f"Most affected host profile was {p} with {n} detections."
        )
    if summary["top_reasons"]:
        r, n = summary["top_reasons"][0]
        bullets.append(f"Most frequent anomaly reason was '{r}' ({n} times).")
    training = summary.get("training", {})
    if training.get("has_training"):
        bullets.append(
            "Benign training window: "
            f"{to_human_ts(training['start_ts'])} to {to_human_ts(training['end_ts'])} "
            f"({training['hours']} closed traffic hours)."
        )
    bullets.append(
        "Interpretation: spikes in detection lines indicate behavior shifts "
        "from learned baseline; confidence rises when deviation is strong, persistent, "
        "and backed by stable baseline history."
    )
    return bullets


def table_rows(rows: List[tuple]) -> str:
    if not rows:
        return "<tr><td colspan='2'>No data</td></tr>"
    return "".join(
        f"<tr><td>{escape(str(k))}</td><td>{escape(str(v))}</td></tr>"
        for k, v in rows
    )


def is_important_event(e: DetectorLogEvent) -> bool:
    # Keep only anomaly/drift signals for the bottom event table.
    important_types = {
        "flow_detection",
        "hourly_detection",
        "drift_update",
        "suspicious_update",
    }
    excluded_messages = {
        "SSL flow received for processing",
        "SSL flow matched with conn flow from DB",
    }

    if e.message in excluded_messages:
        return False
    if e.event_type in important_types:
        return True

    text = f"{e.event_type} {e.message}".lower()
    return ("anomal" in text) or ("drift" in text)


def build_html(
    log_path: Path,
    summary: Dict[str, Any],
    bins: Dict[str, Any],
    events: List[DetectorLogEvent],
) -> str:
    labels = bins["bins"]
    series = bins["series"]
    training = summary.get("training", {})
    min_ts = float(bins.get("min_ts", 0.0)) if labels else None
    max_ts = float(bins.get("max_ts", 0.0)) if labels else None
    training_start_ts = (
        float(training["start_ts"]) if training.get("has_training") else None
    )
    training_end_ts = (
        float(training["end_ts"]) if training.get("has_training") else None
    )
    transitions = update_transition_timestamps(
        events,
        [
            "baseline_update",
            "drift_update",
            "suspicious_update",
            "training_fit",
        ],
    )
    baseline_marker_ts = transitions["baseline_update"]
    drift_marker_ts = transitions["drift_update"]
    suspicious_marker_ts = transitions["suspicious_update"]
    training_fit_marker_ts = transitions["training_fit"]
    feature_series = build_hourly_feature_series(events, bins)
    confidence_series = build_confidence_score_series(events, bins)

    chart_events = svg_polyline_chart(
        "Event Volume Over Time (traffic time)",
        labels,
        {
            "all_events": series.get("all_events", [0] * len(labels)),
            "flow_arrival": series.get("flow_arrival", [0] * len(labels)),
        },
        colors={"all_events": "#2563eb", "flow_arrival": "#0ea5e9"},
        x_min_ts=min_ts,
        x_max_ts=max_ts,
        training_start_ts=training_start_ts,
        training_end_ts=training_end_ts,
        baseline_marker_ts=baseline_marker_ts,
        drift_marker_ts=drift_marker_ts,
        suspicious_marker_ts=suspicious_marker_ts,
        training_fit_marker_ts=training_fit_marker_ts,
    )
    chart_detections = svg_polyline_chart(
        "Detections Over Time (by confidence)",
        labels,
        {
            "detections_total": series.get(
                "detections_total", [0] * len(labels)
            ),
            "detection_high": series.get("detection_high", [0] * len(labels)),
            "detection_medium": series.get(
                "detection_medium", [0] * len(labels)
            ),
            "detection_low": series.get("detection_low", [0] * len(labels)),
        },
        colors={
            "detections_total": "#dc2626",
            "detection_high": "#b91c1c",
            "detection_medium": "#d97706",
            "detection_low": "#f59e0b",
        },
        x_min_ts=min_ts,
        x_max_ts=max_ts,
        training_start_ts=training_start_ts,
        training_end_ts=training_end_ts,
        baseline_marker_ts=baseline_marker_ts,
        drift_marker_ts=drift_marker_ts,
        suspicious_marker_ts=suspicious_marker_ts,
        training_fit_marker_ts=training_fit_marker_ts,
    )
    chart_hourly = svg_polyline_chart(
        "Hourly Detection Events Over Time",
        labels,
        {
            "hourly_detection": series.get(
                "hourly_detection", [0] * len(labels)
            ),
            "flow_detection": series.get("flow_detection", [0] * len(labels)),
        },
        colors={"hourly_detection": "#7c3aed", "flow_detection": "#ef4444"},
        x_min_ts=min_ts,
        x_max_ts=max_ts,
        training_start_ts=training_start_ts,
        training_end_ts=training_end_ts,
        baseline_marker_ts=baseline_marker_ts,
        drift_marker_ts=drift_marker_ts,
        suspicious_marker_ts=suspicious_marker_ts,
        training_fit_marker_ts=training_fit_marker_ts,
    )
    feature_colors = {
        "ssl_flows": "#2563eb",
        "unique_servers": "#16a34a",
        "new_servers": "#dc2626",
        "ja3_changes": "#0f766e",
        "known_server_avg_bytes": "#7c3aed",
    }
    chart_features = svg_polyline_chart(
        "Hourly Feature Values (individual feature numbers)",
        labels,
        {
            k: v
            for k, v in feature_series.items()
            if k
            in (
                "ssl_flows",
                "unique_servers",
                "new_servers",
                "ja3_changes",
                "known_server_avg_bytes",
            )
        },
        colors=feature_colors,
        x_min_ts=min_ts,
        x_max_ts=max_ts,
        training_start_ts=training_start_ts,
        training_end_ts=training_end_ts,
        baseline_marker_ts=baseline_marker_ts,
        drift_marker_ts=drift_marker_ts,
        suspicious_marker_ts=suspicious_marker_ts,
        training_fit_marker_ts=training_fit_marker_ts,
    )
    chart_confidence = svg_polyline_chart(
        "Anomaly Confidence Score Over Time",
        labels,
        {
            "confidence_avg": confidence_series.get(
                "confidence_avg", [0.0] * len(labels)
            ),
            "confidence_max": confidence_series.get(
                "confidence_max", [0.0] * len(labels)
            ),
            "detections_in_bin": confidence_series.get(
                "detections_in_bin", [0.0] * len(labels)
            ),
        },
        colors={
            "confidence_avg": "#0f766e",
            "confidence_max": "#b91c1c",
            "detections_in_bin": "#2563eb",
        },
        x_min_ts=min_ts,
        x_max_ts=max_ts,
        training_start_ts=training_start_ts,
        training_end_ts=training_end_ts,
        baseline_marker_ts=baseline_marker_ts,
        drift_marker_ts=drift_marker_ts,
        suspicious_marker_ts=suspicious_marker_ts,
        training_fit_marker_ts=training_fit_marker_ts,
    )

    top_events = summary["event_counts"].most_common(15)
    host_rows = host_anomaly_rows(events)
    important_events = [e for e in events if is_important_event(e)]
    recent = list(reversed(important_events[-20:]))
    recent_rows = []
    for e in recent:
        event_ts_str = (
            to_human_ts(float(e.event_ts)) if e.event_ts is not None else "n/a"
        )
        recent_rows.append(
            (
                f"{event_ts_str} [{e.event_type}]",
                f"{e.message} | metrics={json.dumps(e.metrics)}",
            )
        )

    bullets = narrative(summary)
    bullets_html = "".join(f"<li>{escape(b)}</li>" for b in bullets)

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HTTPS AD Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; color: #111827; background: #f8fafc; }}
    h1, h2, h3 {{ margin: 0 0 10px 0; }}
    .card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 16px; margin-bottom: 16px; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ border: 1px solid #e5e7eb; padding: 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f3f4f6; }}
    code {{ background: #f3f4f6; padding: 2px 4px; border-radius: 4px; }}
    .small {{ color: #6b7280; font-size: 13px; }}
    .chart-controls {{ margin-top: 4px; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>HTTPS AD Visual Analysis</h1>
    <p class="small">Source log: <code>{escape(str(log_path))}</code></p>
    <p class="small">Generated: {escape(to_human_ts(datetime.now(tz=timezone.utc).timestamp()))}</p>
    <p class="small">Training window (traffic time): {escape(to_human_ts(training["start_ts"])) + " to " + escape(to_human_ts(training["end_ts"])) if training.get("has_training") else "n/a"}</p>
  </div>

    <div class="card">
    <h2>What Happened</h2>
    <ul>{bullets_html}</ul>
    <p class="small">
      Confidence meaning: based on severity + persistence + baseline quality + multi-signal agreement.
      Levels are <code>low</code>, <code>medium</code>, and <code>high</code>.
    </p>
  </div>

  <div class="card">{chart_events}</div>
  <div class="card">{chart_detections}</div>
  <div class="card">{chart_confidence}</div>
  <div class="card">{chart_hourly}</div>
  <div class="card">{chart_features}</div>
  <div class="card">
    <p class="small">
      Tip: move your mouse anywhere inside the plot area to see exact values for that time-bin.
      Vertical lines: blue dotted = baseline update, green dashed = drift update,
      red dashed = suspicious update, teal dashed = training fit.
    </p>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Event Counts</h3>
      <table>
        <thead><tr><th>Event type</th><th>Count</th></tr></thead>
        <tbody>{table_rows(top_events)}</tbody>
      </table>
    </div>
    <div class="card">
      <h3>Top Anomaly Reasons</h3>
      <table>
        <thead><tr><th>Reason</th><th>Count</th></tr></thead>
        <tbody>{table_rows(summary["top_reasons"])}</tbody>
      </table>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Detections by Profile</h3>
      <table>
        <thead><tr><th>Profile</th><th>Detections</th></tr></thead>
        <tbody>{table_rows(summary["top_profiles"])}</tbody>
      </table>
    </div>
    <div class="card">
      <h3>Score Summary</h3>
      <table>
        <tbody>
          <tr><td>Total detections</td><td>{summary["detections"]}</td></tr>
          <tr><td>Confidence counts</td><td>{escape(str(dict(summary["confidence_counts"])))}</td></tr>
          <tr><td>Max hourly anomaly score</td><td>{summary["max_hourly_score"]:.3f}</td></tr>
          <tr><td>Avg hourly anomaly score</td><td>{summary["avg_hourly_score"]:.3f}</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h3>Anomaly Summary by Host</h3>
    <table>
      <thead><tr><th>Profile</th><th>Summary</th></tr></thead>
      <tbody>{table_rows(host_rows)}</tbody>
    </table>
  </div>

  <div class="card">
    <h3>Important Events (latest 20)</h3>
    <table>
      <thead><tr><th>Timestamp + Event</th><th>Details</th></tr></thead>
      <tbody>{table_rows(recent_rows)}</tbody>
    </table>
  </div>
<script>
(() => {{
  const svgs = document.querySelectorAll('svg.ad-chart');
  svgs.forEach((svg) => {{
    const orig = svg.getAttribute('viewBox');
    if (!orig) return;
    let vb = orig.split(' ').map(Number);
    let isPanning = false;
    let panStart = null;
    let dragRect = null;
    let dragStart = null;

    const setVB = () => svg.setAttribute('viewBox', vb.join(' '));
    const resetVB = () => {{ vb = orig.split(' ').map(Number); setVB(); }};

    svg.addEventListener('dblclick', resetVB);

    svg.addEventListener('wheel', (e) => {{
      e.preventDefault();
      const rect = svg.getBoundingClientRect();
      const mx = (e.clientX - rect.left) / rect.width;
      const my = (e.clientY - rect.top) / rect.height;
      const scale = e.deltaY < 0 ? 0.9 : 1.1;
      const [x,y,w,h] = vb;
      const nw = Math.max(20, w * scale);
      const nh = Math.max(20, h * scale);
      vb[0] = x + (w - nw) * mx;
      vb[1] = y + (h - nh) * my;
      vb[2] = nw;
      vb[3] = nh;
      setVB();
    }}, {{ passive:false }});

    svg.addEventListener('mousedown', (e) => {{
      if (e.shiftKey) {{
        dragStart = {{ x: e.offsetX, y: e.offsetY }};
        if (!dragRect) {{
          dragRect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
          dragRect.setAttribute('fill', '#93c5fd');
          dragRect.setAttribute('fill-opacity', '0.25');
          dragRect.setAttribute('stroke', '#2563eb');
          dragRect.setAttribute('stroke-width', '1');
          svg.appendChild(dragRect);
        }}
      }} else {{
        isPanning = true;
        panStart = {{ x: e.clientX, y: e.clientY, vb: vb.slice() }};
      }}
    }});

    svg.addEventListener('mousemove', (e) => {{
      if (dragStart && dragRect) {{
        const x = Math.min(dragStart.x, e.offsetX);
        const w = Math.abs(e.offsetX - dragStart.x);
        dragRect.setAttribute('x', x);
        dragRect.setAttribute('y', 0);
        dragRect.setAttribute('width', w);
        dragRect.setAttribute('height', svg.clientHeight);
      }} else if (isPanning && panStart) {{
        const rect = svg.getBoundingClientRect();
        const dx = (e.clientX - panStart.x) * (panStart.vb[2] / rect.width);
        const dy = (e.clientY - panStart.y) * (panStart.vb[3] / rect.height);
        vb[0] = panStart.vb[0] - dx;
        vb[1] = panStart.vb[1] - dy;
        setVB();
      }}
    }});

    window.addEventListener('mouseup', (e) => {{
      if (dragStart && dragRect) {{
        const rect = svg.getBoundingClientRect();
        const x1 = Math.min(dragStart.x, e.offsetX);
        const x2 = Math.max(dragStart.x, e.offsetX);
        if (x2 - x1 > 8) {{
          const [vx,vy,vw,vh] = vb;
          const nx1 = vx + (x1 / rect.width) * vw;
          const nx2 = vx + (x2 / rect.width) * vw;
          vb[0] = nx1;
          vb[2] = Math.max(20, nx2 - nx1);
          setVB();
        }}
        dragRect.remove();
        dragRect = null;
        dragStart = null;
      }}
      isPanning = false;
      panStart = null;
    }});
  }});
}})();
</script>
</body>
</html>
"""


def main():
    args = parse_args()
    log_path = Path(args.log)
    out_path = Path(args.out)
    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    events = parse_log(log_path)
    summary = summarize(events)
    bins = bin_events(events)
    html = build_html(log_path, summary, bins, events)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    print(f"Report written to: {out_path}")


if __name__ == "__main__":
    main()
