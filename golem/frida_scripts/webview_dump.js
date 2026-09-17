/*
 * WebView interceptor — logs JS bridge interfaces, URL loads, and postMessage.
 * Critical for hybrid app testing (WebView bridge hijack, XSS-to-RCE).
 */

Java.perform(function () {
    function _safeText(value, limit) {
        if (value === null || value === undefined) return null;
        var text = String(value);
        text = text.replace(/(token|cookie|authorization|password|secret)(["'\s:=]+)[^\s,"'}]+/ig, "$1$2<redacted>");
        return text.substring(0, limit || 1000);
    }

    function _origin(value) {
        var text = String(value || "");
        if (/^javascript:/i.test(text)) return "javascript:";
        if (/^data:/i.test(text)) return "data:";
        var match = text.match(/^([a-z][a-z0-9+.-]*:\/\/[^\/?#]+)/i);
        return match ? match[1] : text.split(/[?#]/)[0].substring(0, 300);
    }

    function _sqlEvidence(sql) {
        var text = String(sql || "");
        var operation = (text.trim().match(/^([a-z]+)/i) || [null, "unknown"])[1].toUpperCase();
        var attached = text.match(/\bATTACH\s+(?:DATABASE\s+)?['"]([^'"]+)['"]/i);
        return {
            operation: operation,
            attach_path: attached ? attached[1].substring(0, 500) : null,
            preview: text.replace(/'[^']{8,}'|"[^"]{8,}"/g, "'<redacted>'").substring(0, 1000),
        };
    }

    var _hookedMessageListeners = {};
    function _hookMessageListener(listener) {
        if (!listener) return;
        var className = String(listener.getClass().getName());
        if (_hookedMessageListeners[className]) return;
        _hookedMessageListeners[className] = true;
        try {
            var Listener = Java.use(className);
            Listener.onPostMessage.overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var args = Array.prototype.slice.call(arguments);
                    var data = null;
                    try { data = args[1] ? args[1].getData() : null; } catch (e) {}
                    send({
                        type: "webview",
                        op: "WebMessageListener.onPostMessage",
                        listener_class: className,
                        source_origin: args[2] ? String(args[2]) : null,
                        is_main_frame: args.length > 3 && args[3] !== null
                            ? String(args[3]) === "true"
                            : null,
                        data_preview: _safeText(data, 500),
                        stack: _shortStack(),
                    });
                    return overload.apply(this, args);
                };
            });
        } catch (e) {
            send({ type: "coverage", target: className + ".onPostMessage", status: "unavailable" });
        }
    }

    var _hookedClients = {};
    function _hookWebViewClient(client) {
        if (!client) return;
        var className = String(client.getClass().getName());
        if (_hookedClients[className] || className === "android.webkit.WebViewClient") return;
        _hookedClients[className] = true;
        try {
            var Client = Java.use(className);
            if (Client.shouldOverrideUrlLoading) {
                Client.shouldOverrideUrlLoading.overloads.forEach(function (overload) {
                    overload.implementation = function () {
                        var args = Array.prototype.slice.call(arguments);
                        var url = args[1];
                        try { if (url && url.getUrl) url = url.getUrl(); } catch (e) {}
                        var result = overload.apply(this, args);
                        send({
                            type: "webview",
                            op: "shouldOverrideUrlLoading",
                            client_class: className,
                            origin: _origin(url),
                            url: _safeText(url, 1000),
                            overridden: Boolean(result),
                        });
                        return result;
                    };
                });
            }
            if (Client.onPageFinished) {
                Client.onPageFinished.overloads.forEach(function (overload) {
                    overload.implementation = function () {
                        var args = Array.prototype.slice.call(arguments);
                        send({
                            type: "webview",
                            op: "onPageFinished",
                            client_class: className,
                            origin: _origin(args[1]),
                            url: _safeText(args[1], 1000),
                        });
                        return overload.apply(this, args);
                    };
                });
            }
        } catch (e) {
            send({ type: "coverage", target: className, status: "unavailable" });
        }
    }

    var _hookedPortCallbacks = {};
    function _hookPortCallback(callback) {
        if (!callback) return;
        var className = String(callback.getClass().getName());
        if (_hookedPortCallbacks[className]) return;
        _hookedPortCallbacks[className] = true;
        try {
            var Callback = Java.use(className);
            Callback.onMessage.overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var args = Array.prototype.slice.call(arguments);
                    var data = null;
                    try { data = args[1] ? args[1].getData() : null; } catch (e) {}
                    send({
                        type: "webview",
                        op: "WebMessagePort.onMessage",
                        callback_class: className,
                        data_preview: _safeText(data, 500),
                        stack: _shortStack(),
                    });
                    return overload.apply(this, args);
                };
            });
            send({ type: "coverage", target: className + ".onMessage", status: "monitoring" });
        } catch (e) {
            send({ type: "coverage", target: className + ".onMessage", status: "unavailable" });
        }
    }

    var _hookedPorts = {};
    function _hookPort(port) {
        if (!port) return;
        var className = String(port.getClass().getName());
        if (_hookedPorts[className]) return;
        _hookedPorts[className] = true;
        try {
            var PortClass = Java.use(className);
            if (PortClass.postMessage) {
                PortClass.postMessage.overloads.forEach(function (overload) {
                    overload.implementation = function () {
                        var args = Array.prototype.slice.call(arguments);
                        var data = null;
                        try { data = args[0] ? args[0].getData() : null; } catch (e) {}
                        send({
                            type: "webview",
                            op: "WebMessagePort.postMessage",
                            port_class: className,
                            data_preview: _safeText(data, 500),
                            stack: _shortStack(),
                        });
                        return overload.apply(this, args);
                    };
                });
            }
            if (PortClass.setWebMessageCallback) {
                PortClass.setWebMessageCallback.overloads.forEach(function (overload) {
                    overload.implementation = function () {
                        var args = Array.prototype.slice.call(arguments);
                        _hookPortCallback(args[0]);
                        send({
                            type: "webview",
                            op: "WebMessagePort.setWebMessageCallback",
                            port_class: className,
                            callback_class: args[0] ? String(args[0].getClass().getName()) : null,
                        });
                        return overload.apply(this, args);
                    };
                });
            }
            send({ type: "coverage", target: className, status: "monitoring" });
        } catch (e) {
            send({ type: "coverage", target: className, status: "unavailable" });
        }
    }

    // 1. addJavascriptInterface — log bridge name + methods
    try {
        var WebView = Java.use("android.webkit.WebView");
        var addJavascriptInterface = WebView.addJavascriptInterface.overload(
            "java.lang.Object", "java.lang.String"
        );
        addJavascriptInterface.implementation = function (obj, name) {
            var methods = [];
            var cls = obj.getClass();
            var declaredMethods = cls.getDeclaredMethods();
            for (var i = 0; i < declaredMethods.length; i++) {
                var m = declaredMethods[i];
                var annos = m.getAnnotations();
                var isExposed = false;
                for (var j = 0; j < annos.length; j++) {
                    if (annos[j].toString().indexOf("JavascriptInterface") !== -1) {
                        isExposed = true;
                        break;
                    }
                }
                if (isExposed) {
                    methods.push(m.getName());
                }
            }
            send({
                type: "webview",
                op: "addJavascriptInterface",
                bridge_name: name,
                class: cls.getName(),
                exposed_methods: methods,
                stack: _shortStack(),
            });
            return addJavascriptInterface.call(this, obj, name);
        };
        send({ type: "hook", target: "WebView.addJavascriptInterface", status: "monitoring" });
    } catch (e) {}

    // 2. loadUrl — track all URL loads and javascript: calls
    try {
        var WebView = Java.use("android.webkit.WebView");
        var loadUrl = WebView.loadUrl.overload("java.lang.String");
        loadUrl.implementation = function (url) {
            send({
                type: "webview",
                op: "loadUrl",
                origin: _origin(url),
                url: _safeText(url, 1000),
                is_javascript: url.indexOf("javascript:") === 0,
            });
            return loadUrl.call(this, url);
        };

        var loadUrlWithHeaders = WebView.loadUrl.overload("java.lang.String", "java.util.Map");
        loadUrlWithHeaders.implementation = function (url, headers) {
            var headerNames = [];
            if (headers) {
                var it = headers.entrySet().iterator();
                while (it.hasNext()) {
                    var entry = it.next();
                    headerNames.push(String(entry.getKey()));
                }
            }
            send({
                type: "webview",
                op: "loadUrl",
                origin: _origin(url),
                url: _safeText(url, 1000),
                header_names: headerNames,
            });
            return loadUrlWithHeaders.call(this, url, headers);
        };
    } catch (e) {}

    // 3. loadDataWithBaseURL
    try {
        var WebView = Java.use("android.webkit.WebView");
        var loadDataWithBaseURL = WebView.loadDataWithBaseURL.overload(
            "java.lang.String", "java.lang.String", "java.lang.String",
            "java.lang.String", "java.lang.String"
        );
        loadDataWithBaseURL.implementation = function (baseUrl, data, mimeType, encoding, historyUrl) {
            send({
                type: "webview",
                op: "loadDataWithBaseURL",
                base_origin: _origin(baseUrl),
                base_url: _safeText(baseUrl, 1000),
                mimeType: mimeType,
                data_preview: _safeText(data, 500),
            });
            return loadDataWithBaseURL.call(this, baseUrl, data, mimeType, encoding, historyUrl);
        };
    } catch (e) {}

    // 4. evaluateJavascript
    try {
        var WebView = Java.use("android.webkit.WebView");
        var evaluateJavascript = WebView.evaluateJavascript.overload(
            "java.lang.String", "android.webkit.ValueCallback"
        );
        evaluateJavascript.implementation = function (script, callback) {
            send({
                type: "webview",
                op: "evaluateJavascript",
                script_preview: _safeText(script, 1000),
            });
            return evaluateJavascript.call(this, script, callback);
        };
    } catch (e) {}

    // 5. WebViewClient.shouldOverrideUrlLoading — track navigation decisions
    try {
        var WebViewClient = Java.use("android.webkit.WebViewClient");
        var baseShouldOverride = WebViewClient.shouldOverrideUrlLoading.overload(
            "android.webkit.WebView", "java.lang.String"
        );
        baseShouldOverride.implementation = function (view, url) {
            var result = baseShouldOverride.call(this, view, url);
            send({
                type: "webview",
                op: "shouldOverrideUrlLoading",
                origin: _origin(url),
                url: _safeText(url, 1000),
                overridden: result,
            });
            return result;
        };
    } catch (e) {}

    // 6. AndroidX WebMessage listeners — capture the origin policy at registration.
    ["androidx.webkit.WebViewCompat", "android.support.v4.webkit.WebViewCompat"].forEach(function (name) {
        try {
            var Compat = Java.use(name);
            Compat.addWebMessageListener.overloads.forEach(function (overload) {
                overload.implementation = function () {
                    var args = Array.prototype.slice.call(arguments);
                    var currentOrigin = null;
                    try { currentOrigin = args[0] ? _origin(args[0].getUrl()) : null; } catch (e) {}
                    send({
                        type: "webview",
                        op: "addWebMessageListener",
                        bridge_name: String(args[1]),
                        allowed_origins: args[2] ? String(args[2]) : null,
                        wildcard: args[2] ? String(args[2]).indexOf("*") !== -1 : null,
                        current_origin: currentOrigin,
                        stack: _shortStack(),
                    });
                    _hookMessageListener(args[3]);
                    return overload.apply(this, args);
                };
            });
        } catch (e) {}
    });

    // 7. Message channels and ports — observe creation, delivery, and message shape.
    try {
        var WebView = Java.use("android.webkit.WebView");
        var createChannel = WebView.createWebMessageChannel.overload();
        createChannel.implementation = function () {
            var ports = createChannel.call(this);
            for (var i = 0; i < ports.length; i++) _hookPort(ports[i]);
            send({ type: "webview", op: "createWebMessageChannel", port_count: ports.length });
            return ports;
        };
        var postMessage = WebView.postWebMessage.overload(
            "android.webkit.WebMessage", "android.net.Uri"
        );
        postMessage.implementation = function (message, targetOrigin) {
            send({
                type: "webview",
                op: "postWebMessage",
                target_origin: String(targetOrigin),
                data_preview: _safeText(message ? message.getData() : null, 500),
            });
            return postMessage.call(this, message, targetOrigin);
        };
    } catch (e) {}

    // Track actual WebViewClient subclasses; hooking only the framework base
    // class misses overrides implemented by the application.
    try {
        var WebViewForClient = Java.use("android.webkit.WebView");
        var setClient = WebViewForClient.setWebViewClient.overload("android.webkit.WebViewClient");
        setClient.implementation = function (client) {
            _hookWebViewClient(client);
            send({
                type: "webview",
                op: "setWebViewClient",
                client_class: client ? String(client.getClass().getName()) : null,
            });
            return setClient.call(this, client);
        };
    } catch (e) {}

    try {
        var Port = Java.use("android.webkit.WebMessagePort");
        var portPost = Port.postMessage.overload("android.webkit.WebMessage");
        portPost.implementation = function (message) {
            send({
                type: "webview",
                op: "WebMessagePort.postMessage",
                data_preview: _safeText(message ? message.getData() : null, 500),
                stack: _shortStack(),
            });
            return portPost.call(this, message);
        };
    } catch (e) {}

    // 8. SQLite bridge sinks — retain operation/path evidence, redact literal data.
    try {
        var SQLite = Java.use("android.database.sqlite.SQLiteDatabase");
        SQLite.rawQuery.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var evidence = _sqlEvidence(args[0]);
                send({
                    type: "sqlite",
                    op: "rawQuery",
                    operation: evidence.operation,
                    attach_path: evidence.attach_path,
                    sql_preview: evidence.preview,
                    argument_count: args[1] ? args[1].length : 0,
                    stack: _shortStack(),
                });
                return overload.apply(this, args);
            };
        });
        SQLite.execSQL.overloads.forEach(function (overload) {
            overload.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var evidence = _sqlEvidence(args[0]);
                send({
                    type: "sqlite",
                    op: "execSQL",
                    operation: evidence.operation,
                    attach_path: evidence.attach_path,
                    sql_preview: evidence.preview,
                    argument_count: args.length > 1 && args[1] ? args[1].length : 0,
                    stack: _shortStack(),
                });
                return overload.apply(this, args);
            };
        });
    } catch (e) {}

    // 9. WebSettings — check dangerous settings
    try {
        var WebSettings = Java.use("android.webkit.WebSettings");
        var origSetJSEnabled = WebSettings.setJavaScriptEnabled;
        origSetJSEnabled.implementation = function (enabled) {
            send({ type: "webview", op: "setJavaScriptEnabled", enabled: enabled });
            return origSetJSEnabled.call(this, enabled);
        };
        var origSetAllowFile = WebSettings.setAllowFileAccess;
        origSetAllowFile.implementation = function (allow) {
            send({ type: "webview", op: "setAllowFileAccess", allow: allow });
            return origSetAllowFile.call(this, allow);
        };
        var origSetAllowUniversal = WebSettings.setAllowUniversalAccessFromFileURLs;
        origSetAllowUniversal.implementation = function (allow) {
            if (allow) {
                send({ type: "webview", op: "DANGEROUS_setAllowUniversalAccessFromFileURLs", allow: true });
            }
            return origSetAllowUniversal.call(this, allow);
        };
    } catch (e) {}

    function _shortStack() {
        var stack = Java.use("java.lang.Thread").currentThread().getStackTrace();
        var frames = [];
        for (var i = 3; i < Math.min(stack.length, 8); i++) {
            var f = stack[i].toString();
            if (f.indexOf("frida") === -1 && f.indexOf("dalvik") === -1) {
                frames.push(f);
            }
        }
        return frames.join(" < ");
    }

    send({ type: "status", script: "webview_dump", status: "loaded" });
});
