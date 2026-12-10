'use strict';
// Loaded by every viewer page that scripts/make-viewer.sh generates, before
// viewer.mjs. Each page shows exactly one PDF, named in its
// <meta name="thesis-pdf">. viewer.mjs is patched to ignore the ?file=
// parameter, and the path is checked against the only shapes the site uses,
// so a crafted link cannot make the viewer load anything else.
//
// Reviewers comment with the PDF.js editor (highlight, comment, free text,
// ink) and save the annotated PDF with the download button; the annotations are
// standard PDF annotations, and scripts/extract-comments.py lists them.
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
    options.set('disablePreferences', true); // stored preferences cannot change the options below
    options.set('enableComment', true); // comments on highlights and other annotations
    options.set('enableHighlightFloatingButton', true); // "Highlight" button on a text selection
    options.set('enableSignatureEditor', false);
  });
})();
