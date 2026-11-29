'use strict';

setImmediate(function () {
  Java.perform(function () {
    const FLAG_SECURE = 0x2000;
    const Window = Java.use('android.view.Window');
    const Activity = Java.use('android.app.Activity');

    const addFlags = Window.addFlags.overload('int');
    addFlags.implementation = function (flags) {
      return addFlags.call(this, flags & ~FLAG_SECURE);
    };

    const setFlags = Window.setFlags.overload('int', 'int');
    setFlags.implementation = function (flags, mask) {
      return setFlags.call(this, flags & ~FLAG_SECURE, mask);
    };

    const onResume = Activity.onResume.overload();
    onResume.implementation = function () {
      const result = onResume.call(this);
      this.getWindow().clearFlags(FLAG_SECURE);
      return result;
    };

    let cleared = 0;
    Java.choose('android.app.Activity', {
      onMatch: function (instance) {
        const activity = Java.retain(instance);
        Java.scheduleOnMainThread(function () {
          try {
            activity.getWindow().clearFlags(FLAG_SECURE);
            cleared += 1;
          } catch (_) {
          }
        });
      },
      onComplete: function () {
        send({ type: 'screen_capture', ready: true, activeWindows: cleared });
      },
    });

  });
});
