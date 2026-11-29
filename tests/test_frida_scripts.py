from __future__ import annotations

from pathlib import Path


SCRIPTS = Path(__file__).parents[1] / "golem" / "frida_scripts"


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


def test_passive_monitors_call_saved_overloads_and_redact_values():
    intent = (SCRIPTS / "intent_intercept.js").read_text()
    preferences = (SCRIPTS / "sharedprefs_monitor.js").read_text()
    crypto = (SCRIPTS / "crypto_monitor.js").read_text()

    for recursive_call in (
        "return this.startActivity(",
        "return this.startActivityForResult(",
        "return this.sendBroadcast(",
        "return this.startService(",
        "return this.query(",
        "return this.setData(",
        "return this.getString(",
        "return this.putString(",
        "return this.doFinal(",
        "return this.digest(",
        "return this.$init(",
    ):
        assert recursive_call not in intent + preferences + crypto

    assert "extra_keys" in intent
    assert "extrasObj" not in intent
    assert "value_length" in preferences
    assert "value: result" not in preferences
    assert "key_hex" not in crypto
    assert "input_hex" not in crypto
    assert "iv_hex" not in crypto


def test_bypass_scripts_do_not_reenter_overridden_methods():
    ssl = (SCRIPTS / "ssl_bypass.js").read_text()
    root = (SCRIPTS / "root_bypass.js").read_text()
    emulator = (SCRIPTS / "emulator_bypass.js").read_text()

    assert "this.init(km" not in ssl
    assert "this.exists.call(this)" not in root
    assert "this.exists.call(this)" not in emulator


def test_file_write_trace_reports_canonical_targets_and_calls_saved_overloads():
    script = (SCRIPTS / "file_write_trace.js").read_text()

    assert "getCanonicalPath" in script
    assert "getAbsolutePath" in script
    assert "fileConstructor.call(this, file)" in script
    assert "fileModeConstructor.call(this, file, append)" in script
    assert "return this.$init(" not in script


def test_react_native_bundle_trace_covers_file_asset_and_network_loaders():
    script = (SCRIPTS / "react_native_bundle_trace.js").read_text()

    for loader in (
        "createFileLoader",
        "createAssetLoader",
        "createCachedBundleFromNetworkLoader",
    ):
        assert loader in script
    assert "fileLoader.call(this" in script
    assert "assetLoader.call(this" in script
    assert "networkLoader.call(this" in script
