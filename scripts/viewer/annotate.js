'use strict';
// Loaded by every viewer page that scripts/make-viewer.sh generates, before
// viewer.mjs. Each page shows exactly one PDF, named in its
// <meta name="thesis-pdf">. viewer.mjs is patched to ignore the ?file=
// parameter, and the path is checked against the only shapes the site uses,
// so a crafted link cannot make the viewer load anything else. Once PDF.js is
// initialised, the Hypothesis client is added; its settings are in the page's
// js-hypothesis-config block.
(function () {
  // PDF.js fires webviewerloaded at the parent document when the page is framed
  // by a same-origin page. Viewer pages run only at top level: framed, they get
  // no PDF.
  if (window.top !== window.self) {
    return;
  }
  const PDF_PATH = /^\.\.\/\.\.\/(latest|review\/[0-9]+)\/main\.pdf$/;
  document.addEventListener('webviewerloaded', function () {
    const meta = document.querySelector('meta[name="thesis-pdf"]');
    const path = meta ? meta.getAttribute('content') : '';
    if (!PDF_PATH.test(path)) {
      throw new Error('viewer page names no valid thesis PDF');
    }
    const options = window.PDFViewerApplicationOptions;
    options.set('defaultUrl', path);
    options.set('enableScripting', false); // the thesis PDF has no JavaScript
    options.set('disablePreferences', true); // stored preferences cannot re-enable it
    // PDF.js's own editor (highlight, text, ink, image, comments) saves only
    // into a local copy, never to Hypothesis: hide it so comments go to one place.
    options.set('annotationEditorMode', -1);
    window.PDFViewerApplication.initializedPromise.then(function () {
      const client = document.createElement('script');
      client.src = 'https://hypothes.is/embed.js';
      document.body.append(client);
    });
  });
})();
