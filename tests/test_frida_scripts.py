from __future__ import annotations

from pathlib import Path


def test_webview_monitor_covers_hybrid_boundaries_without_recursive_hooks():
    script = (
        Path(__file__).parents[1] / "golem" / "frida_scripts" / "webview_dump.js"
    ).read_text()

    for surface in (
        "addWebMessageListener",
        "WebMessageListener.onPostMessage",
        "createWebMessageChannel",
        "WebMessagePort.postMessage",
        "WebMessagePort.onMessage",
        "WebMessagePort.setWebMessageCallback",
        "shouldOverrideUrlLoading",
        "onPageFinished",
        'op: "rawQuery"',
        'op: "execSQL"',
        "attach_path",
    ):
        assert surface in script

    for recursive_call in (
        "return this.addJavascriptInterface(",
        "return this.loadUrl(",
        "return this.loadDataWithBaseURL(",
        "return this.evaluateJavascript(",
        "this.shouldOverrideUrlLoading(",
    ):
        assert recursive_call not in script

    assert "header_names" in script
    assert "entry.getValue()" not in script
    assert "<redacted>" in script
