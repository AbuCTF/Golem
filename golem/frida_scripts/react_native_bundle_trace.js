'use strict';

setImmediate(function () {
  Java.perform(function () {
    const Companion = Java.use('com.facebook.react.bridge.JSBundleLoader$Companion');

    const fileLoader = Companion.createFileLoader.overload(
      'java.lang.String',
      'java.lang.String',
      'boolean'
    );
    fileLoader.implementation = function (fileName, assetUrl, synchronous) {
      send({
        type: 'react_native_bundle',
        loader: 'file',
        fileName: String(fileName),
        assetUrl: String(assetUrl),
        synchronous: Boolean(synchronous),
      });
      return fileLoader.call(this, fileName, assetUrl, synchronous);
    };

    const assetLoader = Companion.createAssetLoader.overload(
      'android.content.Context',
      'java.lang.String',
      'boolean'
    );
    assetLoader.implementation = function (context, assetUrl, synchronous) {
      send({
        type: 'react_native_bundle',
        loader: 'asset',
        assetUrl: String(assetUrl),
        synchronous: Boolean(synchronous),
      });
      return assetLoader.call(this, context, assetUrl, synchronous);
    };

    const networkLoader = Companion.createCachedBundleFromNetworkLoader.overload(
      'java.lang.String',
      'java.lang.String'
    );
    networkLoader.implementation = function (sourceUrl, cachedFileLocation) {
      send({
        type: 'react_native_bundle',
        loader: 'network-cache',
        sourceUrl: String(sourceUrl),
        cachedFileLocation: String(cachedFileLocation),
      });
      return networkLoader.call(this, sourceUrl, cachedFileLocation);
    };

    send({ type: 'react_native_bundle_trace', ready: true });
  });
});
