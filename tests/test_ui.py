"""Static UI hygiene checks for ScrupleOS."""

from __future__ import annotations

import re
from pathlib import Path


def test_index_html_and_app_js_offline_and_csp_hygiene() -> None:
    static_dir = Path(__file__).resolve().parents[1] / "scruple_os" / "static"
    html = (static_dir / "index.html").read_text(encoding="utf-8")
    js = (static_dir / "app.js").read_text(encoding="utf-8")
    chain_js = (static_dir / "chain.js").read_text(encoding="utf-8")
    richlist_js = (static_dir / "richlist.js").read_text(encoding="utf-8")
    skyline_js = (static_dir / "skyline.js").read_text(encoding="utf-8")
    field_js = (static_dir / "field.js").read_text(encoding="utf-8")
    wallets_js = (static_dir / "wallets.js").read_text(encoding="utf-8")
    css = (static_dir / "brand.css").read_text(encoding="utf-8")

    # Strict CSP compliance: zero inline scripts and zero inline style= attributes in HTML
    assert '<script src="static/app.js"></script>' in html
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    assert "style=" not in html
    assert "data-h=\"0\"" in html.split('id="sklRangeTabs"')[1].split("</div>")[0]
    assert "data-h=\"0\"" not in html.split('id="rangeGrp"')[1].split("</div>")[0]
    assert 'id="pageTabWallets"' in html and 'id="pageWallets"' in html and "static/wallets.js" in html
    assert "localStorage" not in wallets_js and ".innerHTML" not in wallets_js

    # Decluttered UI checks: removed noisy pending/smoothed controls and redundant header chips
    assert "mPend" not in html and "mPend" not in js
    assert "smoothBtn" not in html and "smoothBtn" not in js
    assert "drawSpark" not in js  # regression: fetchHist must redraw via drawChart()
    for removed in ("chipHost", "chipMode", "chipWin", "bannerOffline"):
        assert removed not in html and removed not in js

    # Zero external CDN links and zero unsafe DOM/JS anti-patterns
    combined = html + "\n" + js + "\n" + chain_js + "\n" + richlist_js + "\n" + skyline_js + "\n" + field_js + "\n" + wallets_js + "\n" + css
    assert "http://" not in combined
    assert "https://" not in combined
    assert "document.write" not in combined
    assert ".innerHTML" not in combined
    assert 'strokeStyle = "var(--' not in combined
    assert 'strokeStyle="var(--' not in combined
    assert ("fire" + "wisp.de") not in combined
    assert "de-DE" not in combined

    # Required fleet, watch-only, epoch, config modal, and auth hooks across HTML + JS
    html_and_js = html + "\n" + js
    for needle in (
        "api/v1/auth/status",
        "api/v1/auth/logout",
        "api/v1/auth/challenge",
        "api/v1/auth/login",
        "api/v1/fleet",
        "api/v1/wallet",
        "api/v1/history",
        "api/v1/config",
        "api/v1/settings",
        "api/v1/refresh",
        "static/nip46.bundle.js",
        "static/app.js",
        "ScrupleNIP46",
        "nsec1",
        "epBar",
        "workersBody",
        "ledgerBody",
        "cfgModal",
        "refreshBtn",
        "setAddrInput",
        "setSave",
        "cpuModel",
        "chartBox",
        "chartSvg",
        "chartPlot",
        "chartYAxis",
        "chartXAxis",
        "chartTip",
        "cfgLogsDetails",
        "logsRefreshBtn",
        "logsExportBtn",
        "logsPre",
        "api/v1/logs",
        "cfgNodeSec",
        "setLocalNode",
        "setRpcUrl",
        "setNodeDir",
        "woNoNodeNote",
        "panelHealth",
        "healthTitle",
        "healthTargetSel",
        "healthHostView",
        "healthWorkerView",
        "wkNoSensorNote",
        "pageTabChain",
        "pageChain",
        "pageTabRich",
        "pageTabSkyline",
        "pageTabField",
        "pageField",
        "fldCanvas",
        "fldCards",
        "static/field.js",
        "pageSkyline",
        "sklCanvas",
        "static/skyline.js",
        "pageRich",
        "versusPanel",
        "vsBody",
        "rlWalletCards",
        "rlTopBody",
        "static/richlist.js",
        "cbGrid",
        "static/chain.js",
        "paneChain",
        "recentBlocksBody",
        "mempoolBody",
    ):
        assert needle in html_and_js
