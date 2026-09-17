'use strict';

// Passive network diagnostics. This script does not bypass TLS or alter calls.
Java.perform(function () {
    function emit(event) {
        event.type = event.type || 'network';
        event.ts = Date.now();
        send(event);
    }

    function safeUrl(value) {
        try {
            var url = Java.use('java.net.URL').$new(String(value));
            var port = url.getPort();
            return url.getProtocol() + '://' + url.getHost() +
                (port >= 0 ? ':' + port : '') + url.getPath() +
                (url.getQuery() ? '?<redacted>' : '');
        } catch (_) {
            return String(value).split('?')[0];
        }
    }

    try {
        var URL = Java.use('java.net.URL');
        var open = URL.openConnection.overload();
        open.implementation = function () {
            emit({ type: 'network_open', stack: 'java.net.URL', url: safeUrl(this.toString()) });
            return open.call(this);
        };
    } catch (error) {
        emit({ type: 'hook_unavailable', hook: 'java.net.URL.openConnection', error: String(error) });
    }

    try {
        var HttpConnection = Java.use('com.android.okhttp.internal.huc.HttpURLConnectionImpl');
        var connect = HttpConnection.connect.overload();
        connect.implementation = function () {
            var url = safeUrl(this.getURL().toString());
            emit({ type: 'network_connect', stack: 'android-okhttp', url: url });
            try {
                return connect.call(this);
            } catch (error) {
                emit({ type: 'network_error', stack: 'android-okhttp', url: url, error: String(error) });
                throw error;
            }
        };
    } catch (error) {
        emit({ type: 'hook_unavailable', hook: 'android-okhttp', error: String(error) });
    }

    try {
        var OkHttpClient = Java.use('okhttp3.OkHttpClient');
        var newCall = OkHttpClient.newCall.overload('okhttp3.Request');
        newCall.implementation = function (request) {
            emit({
                type: 'network_request',
                stack: 'okhttp3',
                method: String(request.method()),
                url: safeUrl(request.url().toString())
            });
            return newCall.call(this, request);
        };
    } catch (error) {
        emit({ type: 'hook_unavailable', hook: 'okhttp3.OkHttpClient.newCall', error: String(error) });
    }

    try {
        var Policy = Java.use('android.security.NetworkSecurityPolicy');
        var permitted = Policy.isCleartextTrafficPermitted.overload('java.lang.String');
        permitted.implementation = function (host) {
            var result = permitted.call(this, host);
            emit({ type: 'cleartext_policy', host: String(host), permitted: result });
            return result;
        };
    } catch (error) {
        emit({ type: 'hook_unavailable', hook: 'NetworkSecurityPolicy', error: String(error) });
    }

    emit({ type: 'ready', script: 'network_monitor' });
});
