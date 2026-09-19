'use strict';

Java.perform(function () {
    var interesting = [
        'token', 'auth', 'session', 'cookie', 'password', 'secret', 'key', 'api',
        'jwt', 'bearer', 'refresh', 'access', 'user', 'email', 'phone', 'account',
        'login', 'credential', 'flag', 'feature', 'debug', 'admin', 'premium',
        'pro', 'pin', 'otp', '2fa', 'mfa',
    ];

    function isInteresting(key, value) {
        if (!key) return false;
        var lower = String(key).toLowerCase();
        for (var i = 0; i < interesting.length; i++) {
            if (lower.indexOf(interesting[i]) !== -1) return true;
        }
        return typeof value === 'string' && (value.indexOf('eyJ') === 0 || value.length > 40);
    }

    function valueShape(value) {
        if (value === null || value === undefined) return { value_type: 'null', value_length: 0 };
        var text = String(value);
        return {
            value_type: typeof value,
            value_length: text.length,
            jwt_like: text.indexOf('eyJ') === 0,
        };
    }

    try {
        var Preferences = Java.use('android.app.SharedPreferencesImpl');
        var getString = Preferences.getString.overload('java.lang.String', 'java.lang.String');
        getString.implementation = function (key, defaultValue) {
            var result = getString.call(this, key, defaultValue);
            if (isInteresting(key, result)) {
                var event = valueShape(result);
                event.type = 'sharedprefs';
                event.op = 'getString';
                event.file = String(this.mFile.value.getName());
                event.key = String(key).substring(0, 200);
                send(event);
            }
            return result;
        };
        var getInt = Preferences.getInt.overload('java.lang.String', 'int');
        getInt.implementation = function (key, defaultValue) {
            var result = getInt.call(this, key, defaultValue);
            if (isInteresting(key, null)) {
                send({ type: 'sharedprefs', op: 'getInt', key: String(key).substring(0, 200) });
            }
            return result;
        };
        var getBoolean = Preferences.getBoolean.overload('java.lang.String', 'boolean');
        getBoolean.implementation = function (key, defaultValue) {
            var result = getBoolean.call(this, key, defaultValue);
            if (isInteresting(key, null)) {
                send({ type: 'sharedprefs', op: 'getBoolean', key: String(key).substring(0, 200) });
            }
            return result;
        };
    } catch (error) {
        send({ type: 'coverage', target: 'SharedPreferencesImpl.get', status: 'unavailable' });
    }

    try {
        var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
        var putString = Editor.putString.overload('java.lang.String', 'java.lang.String');
        putString.implementation = function (key, value) {
            if (isInteresting(key, value)) {
                var event = valueShape(value);
                event.type = 'sharedprefs';
                event.op = 'putString';
                event.key = String(key).substring(0, 200);
                send(event);
            }
            return putString.call(this, key, value);
        };
        var putBoolean = Editor.putBoolean.overload('java.lang.String', 'boolean');
        putBoolean.implementation = function (key, value) {
            if (isInteresting(key, null)) {
                send({ type: 'sharedprefs', op: 'putBoolean', key: String(key).substring(0, 200) });
            }
            return putBoolean.call(this, key, value);
        };
        var putInt = Editor.putInt.overload('java.lang.String', 'int');
        putInt.implementation = function (key, value) {
            if (isInteresting(key, null)) {
                send({ type: 'sharedprefs', op: 'putInt', key: String(key).substring(0, 200) });
            }
            return putInt.call(this, key, value);
        };
        var remove = Editor.remove.overload('java.lang.String');
        remove.implementation = function (key) {
            if (isInteresting(key, null)) {
                send({ type: 'sharedprefs', op: 'remove', key: String(key).substring(0, 200) });
            }
            return remove.call(this, key);
        };
    } catch (error) {
        send({ type: 'coverage', target: 'SharedPreferencesImpl.Editor', status: 'unavailable' });
    }

    send({ type: 'status', script: 'sharedprefs_monitor', status: 'loaded' });
});
