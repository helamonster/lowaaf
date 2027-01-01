'use strict';

// All browser suites share the same display and pacing settings.
module.exports = function browserLaunchOptions() {
  const options = { headless: process.env.LOWAAF_WEB_HEADFUL !== '1', args: ['--no-sandbox'] };
  if (process.env.CHROME_EXECUTABLE_PATH) options.executablePath = process.env.CHROME_EXECUTABLE_PATH;
  if (process.env.LOWAAF_WEB_SLOWMO) {
    const slowMo = Number(process.env.LOWAAF_WEB_SLOWMO);
    if (!Number.isFinite(slowMo) || slowMo < 0) throw new Error('LOWAAF_WEB_SLOWMO must be a nonnegative number');
    options.slowMo = slowMo;
  }
  return options;
};
