'use strict';

Java.perform(function () {
    function stack() {
        var frames = Java.use('java.lang.Thread').currentThread().getStackTrace();
        var out = [];
        for (var i = 3; i < Math.min(frames.length, 9); i++) {
            var frame = String(frames[i]);
            if (frame.indexOf('frida') === -1 && frame.indexOf('dalvik') === -1) out.push(frame);
        }
        return out.join(' < ');
    }

    try {
        var Cipher = Java.use('javax.crypto.Cipher');
        var cipherFinal = Cipher.doFinal.overload('[B');
        cipherFinal.implementation = function (input) {
            var result = cipherFinal.call(this, input);
            send({
                type: 'crypto',
                op: 'doFinal',
                algorithm: String(this.getAlgorithm()),
                input_length: input ? input.length : 0,
                output_length: result ? result.length : 0,
                stack: stack(),
            });
            return result;
        };
    } catch (error) {
        send({ type: 'coverage', target: 'Cipher.doFinal', status: 'unavailable' });
    }

    try {
        var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
        var keyInit = SecretKeySpec.$init.overload('[B', 'java.lang.String');
        keyInit.implementation = function (key, algorithm) {
            send({
                type: 'crypto',
                op: 'key_created',
                algorithm: String(algorithm),
                key_length: key ? key.length : 0,
                stack: stack(),
            });
            return keyInit.call(this, key, algorithm);
        };
    } catch (error) {
        send({ type: 'coverage', target: 'SecretKeySpec', status: 'unavailable' });
    }

    try {
        var MessageDigest = Java.use('java.security.MessageDigest');
        var digest = MessageDigest.digest.overload('[B');
        digest.implementation = function (input) {
            var result = digest.call(this, input);
            send({
                type: 'crypto',
                op: 'digest',
                algorithm: String(this.getAlgorithm()),
                input_length: input ? input.length : 0,
                output_length: result ? result.length : 0,
            });
            return result;
        };
    } catch (error) {
        send({ type: 'coverage', target: 'MessageDigest.digest', status: 'unavailable' });
    }

    try {
        var Mac = Java.use('javax.crypto.Mac');
        var macFinal = Mac.doFinal.overload('[B');
        macFinal.implementation = function (input) {
            var result = macFinal.call(this, input);
            send({
                type: 'crypto',
                op: 'mac',
                algorithm: String(this.getAlgorithm()),
                input_length: input ? input.length : 0,
                output_length: result ? result.length : 0,
            });
            return result;
        };
    } catch (error) {
        send({ type: 'coverage', target: 'Mac.doFinal', status: 'unavailable' });
    }

    try {
        var IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
        var ivInit = IvParameterSpec.$init.overload('[B');
        ivInit.implementation = function (iv) {
            send({
                type: 'crypto',
                op: 'iv_created',
                iv_length: iv ? iv.length : 0,
                stack: stack(),
            });
            return ivInit.call(this, iv);
        };
    } catch (error) {
        send({ type: 'coverage', target: 'IvParameterSpec', status: 'unavailable' });
    }

    send({ type: 'status', script: 'crypto_monitor', status: 'loaded' });
});
