'use strict';

Java.perform(function () {
    function safeUri(value) {
        if (!value) return null;
        return String(value).split(/[?#]/)[0].substring(0, 500);
    }

    function intentDetails(intent) {
        var out = {};
        try { out.action = intent.getAction(); } catch (_) {}
        try { out.data = safeUri(intent.getData()); } catch (_) {}
        try {
            var component = intent.getComponent();
            if (component) out.component = component.flattenToString();
        } catch (_) {}
        try {
            var categories = intent.getCategories();
            if (categories) {
                out.categories = [];
                var categoryIterator = categories.iterator();
                while (categoryIterator.hasNext()) out.categories.push(String(categoryIterator.next()));
            }
        } catch (_) {}
        try {
            var extras = intent.getExtras();
            if (extras) {
                out.extra_keys = [];
                var keyIterator = extras.keySet().iterator();
                while (keyIterator.hasNext()) out.extra_keys.push(String(keyIterator.next()));
            }
        } catch (_) {}
        try { out.flags = '0x' + (intent.getFlags() >>> 0).toString(16); } catch (_) {}
        try { out.mime_type = intent.getType(); } catch (_) {}
        return out;
    }

    try {
        var Activity = Java.use('android.app.Activity');
        var startActivity = Activity.startActivity.overload('android.content.Intent');
        startActivity.implementation = function (intent) {
            send({ type: 'intent', op: 'startActivity', intent: intentDetails(intent) });
            return startActivity.call(this, intent);
        };
        var startActivityForResult = Activity.startActivityForResult.overload(
            'android.content.Intent', 'int'
        );
        startActivityForResult.implementation = function (intent, requestCode) {
            send({
                type: 'intent',
                op: 'startActivityForResult',
                intent: intentDetails(intent),
                request_code: requestCode,
            });
            return startActivityForResult.call(this, intent, requestCode);
        };
    } catch (error) {
        send({ type: 'coverage', target: 'Activity.startActivity', status: 'unavailable' });
    }

    try {
        var ContextWrapper = Java.use('android.content.ContextWrapper');
        var sendBroadcast = ContextWrapper.sendBroadcast.overload('android.content.Intent');
        sendBroadcast.implementation = function (intent) {
            send({ type: 'intent', op: 'sendBroadcast', intent: intentDetails(intent) });
            return sendBroadcast.call(this, intent);
        };
        var startService = ContextWrapper.startService.overload('android.content.Intent');
        startService.implementation = function (intent) {
            send({ type: 'intent', op: 'startService', intent: intentDetails(intent) });
            return startService.call(this, intent);
        };
    } catch (error) {
        send({ type: 'coverage', target: 'ContextWrapper IPC', status: 'unavailable' });
    }

    try {
        var ContentResolver = Java.use('android.content.ContentResolver');
        var query = ContentResolver.query.overload(
            'android.net.Uri', '[Ljava.lang.String;', 'java.lang.String',
            '[Ljava.lang.String;', 'java.lang.String'
        );
        query.implementation = function (uri, projection, selection, selectionArgs, sortOrder) {
            send({
                type: 'intent',
                op: 'contentResolver.query',
                uri: safeUri(uri),
                projection_count: projection ? projection.length : 0,
                has_selection: Boolean(selection),
                selection_arg_count: selectionArgs ? selectionArgs.length : 0,
            });
            return query.call(this, uri, projection, selection, selectionArgs, sortOrder);
        };
    } catch (error) {
        send({ type: 'coverage', target: 'ContentResolver.query', status: 'unavailable' });
    }

    try {
        var Intent = Java.use('android.content.Intent');
        var setData = Intent.setData.overload('android.net.Uri');
        setData.implementation = function (uri) {
            if (uri) {
                var scheme = String(uri.getScheme() || '');
                if (scheme && ['content', 'file', 'android-app'].indexOf(scheme) === -1) {
                    send({ type: 'intent', op: 'setData', scheme: scheme, uri: safeUri(uri) });
                }
            }
            return setData.call(this, uri);
        };
    } catch (error) {
        send({ type: 'coverage', target: 'Intent.setData', status: 'unavailable' });
    }

    send({ type: 'status', script: 'intent_intercept', status: 'loaded' });
});
