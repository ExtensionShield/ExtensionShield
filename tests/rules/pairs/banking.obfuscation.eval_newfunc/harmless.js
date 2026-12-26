// The line many bundlers emit to find the global object.
const root = new Function('return this')();
root.appReady = true;
