"""Privacy-minimized Prometheus text exposition exporter for ScrupleOS."""

from __future__ import annotations

from typing import Any


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _emit_gauge(
    lines: list[str],
    name: str,
    help_text: str,
    samples: list[tuple[dict[str, str] | None, float | int]],
) -> None:
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} gauge")
    for labels, val in samples:
        if labels:
            lbl_str = ",".join(
                f'{k}="{_escape_label(str(v))}"' for k, v in sorted(labels.items())
            )
            lines.append(f"{name}{{{lbl_str}}} {val}")
        else:
            lines.append(f"{name} {val}")


def render_prometheus_metrics(fleet: dict[str, Any], wallet: dict[str, Any]) -> str:
    """Render Prometheus metrics with low-cardinality rig_id labels only (no addresses/paths)."""
    lines: list[str] = []

    _emit_gauge(
        lines,
        "scruple_fleet_hashrate_hps",
        "Total active Scruple fleet RandomX hashrate in H/s",
        [(None, float(fleet.get("total_hashrate_hps") or 0.0))],
    )
    _emit_gauge(
        lines,
        "scruple_fleet_active_rigs",
        "Number of non-stale actively mining rigs",
        [(None, int(fleet.get("active_rigs") or 0))],
    )
    _emit_gauge(
        lines,
        "scruple_fleet_total_rigs",
        "Total known rigs in fleet telemetry",
        [(None, int(fleet.get("total_rigs") or 0))],
    )
    _emit_gauge(
        lines,
        "scruple_fleet_active_workers",
        "Total active solo/pool workers across rigs",
        [(None, int(fleet.get("active_workers") or 0))],
    )
    _emit_gauge(
        lines,
        "scruple_fleet_blocks_found_total",
        "Total blocks found across rigs",
        [(None, int(fleet.get("blocks_found_total") or 0))],
    )

    rigs = fleet.get("rigs") or []
    hr_samples: list[tuple[dict[str, str] | None, float | int]] = []
    temp_samples: list[tuple[dict[str, str] | None, float | int]] = []
    watt_samples: list[tuple[dict[str, str] | None, float | int]] = []
    hpw_samples: list[tuple[dict[str, str] | None, float | int]] = []
    stale_samples: list[tuple[dict[str, str] | None, float | int]] = []
    regr_samples: list[tuple[dict[str, str] | None, float | int]] = []
    warn_samples: list[tuple[dict[str, str] | None, float | int]] = []
    height_samples: list[tuple[dict[str, str] | None, float | int]] = []

    for r in rigs:
        rid = str(r.get("rig_id") or "unknown")
        lbl = {"rig": rid}
        if r.get("total_hashrate_hps") is not None:
            hr_samples.append((lbl, float(r["total_hashrate_hps"])))
        if r.get("temp_c") is not None:
            temp_samples.append((lbl, float(r["temp_c"])))
        if r.get("power_watts") is not None:
            watt_samples.append((lbl, float(r["power_watts"])))
        if r.get("hashes_per_watt") is not None:
            hpw_samples.append((lbl, float(r["hashes_per_watt"])))
        stale_samples.append((lbl, 1 if (r.get("fresh") or {}).get("stale") else 0))
        regr_samples.append((lbl, 1 if r.get("config_regression") else 0))
        warn_samples.append((lbl, len(r.get("security_warnings") or [])))
        if r.get("node_height") is not None:
            height_samples.append((lbl, int(r["node_height"])))

    if hr_samples:
        _emit_gauge(lines, "scruple_rig_hashrate_hps", "Per-rig RandomX hashrate in H/s", hr_samples)
    if temp_samples:
        _emit_gauge(lines, "scruple_rig_temp_celsius", "Per-rig CPU temperature in Celsius", temp_samples)
    if watt_samples:
        _emit_gauge(lines, "scruple_rig_power_watts", "Per-rig CPU package power in Watts", watt_samples)
    if hpw_samples:
        _emit_gauge(lines, "scruple_rig_hashes_per_watt", "Per-rig mining efficiency in H/W", hpw_samples)
    if stale_samples:
        _emit_gauge(lines, "scruple_rig_stale", "1 if rig telemetry is stale, else 0", stale_samples)
    if regr_samples:
        _emit_gauge(lines, "scruple_rig_config_regression", "1 if rig has a config regression, else 0", regr_samples)
    if warn_samples:
        _emit_gauge(lines, "scruple_rig_security_warnings", "Count of active security warnings on rig", warn_samples)
    if height_samples:
        _emit_gauge(lines, "scruple_node_height", "Reported Scruple node block height per rig", height_samples)

    if wallet.get("ok"):
        _emit_gauge(
            lines,
            "scruple_wallet_mature_xsl",
            "Watch-only mature spendable XSL balance",
            [(None, float(wallet.get("mature_xsl") or 0.0))],
        )
        _emit_gauge(
            lines,
            "scruple_wallet_immature_xsl",
            "Watch-only immature coinbase XSL balance",
            [(None, float(wallet.get("immature_xsl") or 0.0))],
        )
        _emit_gauge(
            lines,
            "scruple_wallet_total_xsl",
            "Watch-only total XSL balance",
            [(None, float(wallet.get("total_xsl") or 0.0))],
        )
        _emit_gauge(
            lines,
            "scruple_wallet_immature_blocks",
            "Number of immature coinbase UTXOs awaiting maturity",
            [(None, len(wallet.get("immature_blocks") or []))],
        )

    return "\n".join(lines) + "\n"
