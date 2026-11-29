'use strict';

setImmediate(function () {
  Java.perform(function () {
    const FileOutputStream = Java.use('java.io.FileOutputStream');

    function describe(file) {
      let canonical = null;
      let absolute = null;
      try {
        canonical = file.getCanonicalPath().toString();
      } catch (_) {
      }
      try {
        absolute = file.getAbsolutePath().toString();
      } catch (_) {
      }
      return { canonicalPath: canonical, absolutePath: absolute };
    }

    const fileConstructor = FileOutputStream.$init.overload('java.io.File');
    fileConstructor.implementation = function (file) {
      send({ type: 'file_write', append: false, ...describe(file) });
      return fileConstructor.call(this, file);
    };

    const fileModeConstructor = FileOutputStream.$init.overload('java.io.File', 'boolean');
    fileModeConstructor.implementation = function (file, append) {
      send({ type: 'file_write', append: Boolean(append), ...describe(file) });
      return fileModeConstructor.call(this, file, append);
    };

    send({ type: 'file_write_trace', ready: true });
  });
});
