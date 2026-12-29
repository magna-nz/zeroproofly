/* ZeroProofly docs: menu on phones, pausing the diagram, the proof animation, the message diagram, syntax highlighting, copy buttons, active-section nav.
   Everything here is progressive enhancement. With JavaScript off the page is
   still complete: code is plain text, the nav still links to every anchor. */
(function () {
  'use strict';

  /* ---------------- menu on phones ---------------- */

  var menu = document.querySelector('.menu');
  var sidebar = document.querySelector('.sidebar');
  if (menu && sidebar) {
    var showMenu = function (open) {
      sidebar.classList.toggle('open', open);
      menu.setAttribute('aria-expanded', String(open));
    };
    menu.addEventListener('click', function () { showMenu(!sidebar.classList.contains('open')); });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && sidebar.classList.contains('open')) { showMenu(false); menu.focus(); }
    });
    // The open menu covers the page, so close it when the keyboard moves on to something under it.
    document.addEventListener('focusin', function (e) {
      if (sidebar.classList.contains('open') && e.target !== menu && !sidebar.contains(e.target)) showMenu(false);
    });
  }

  /* ---------------- pausing the moving pictures ---------------- */

  document.querySelectorAll('picture source[media]').forEach(function (source) {
    var moves = !window.matchMedia(source.media).matches;
    var play = document.createElement('button');
    play.type = 'button';
    play.className = 'play';
    play.textContent = moves ? 'Pause' : 'Play the animation';
    play.addEventListener('click', function () {
      moves = !moves;
      source.media = moves ? 'not all' : 'all';
      play.textContent = moves ? 'Pause' : 'Play the animation';
    });
    source.parentNode.insertAdjacentElement('afterend', play);
  });

  /* ---------------- the proof animation, step by step ---------------- */

  var anim = document.querySelector('.zk-anim');
  if (anim) {
    var parts = anim.querySelectorAll('svg .zk-step');
    var texts = anim.querySelectorAll('.zk-text li');
    var count = texts.length;
    var at = count;
    var timer = null;
    var still = window.matchMedia('(prefers-reduced-motion: reduce)');
    var bar = document.createElement('div');
    bar.className = 'zk-controls';
    var makeButton = function (label) {
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'play';
      button.textContent = label;
      bar.appendChild(button);
      return button;
    };
    var back = makeButton('Back');
    var playing = makeButton('Play');
    var next = makeButton('Next');
    var status = document.createElement('span');
    status.className = 'zk-small';
    status.setAttribute('aria-live', 'polite');
    bar.appendChild(status);

    var show = function (step, said) {
      at = step;
      for (var p = 0; p < parts.length; p++) {
        parts[p].classList.toggle('zk-shown', Number(parts[p].getAttribute('data-step')) <= at);
      }
      for (var s = 0; s < texts.length; s++) {
        texts[s].classList.toggle('zk-current', s + 1 === at);
      }
      // Say the step only when the reader moved it, not on every tick of the timer.
      status.textContent = said ? 'Step ' + at + ' of ' + count + ': ' + texts[at - 1].textContent : 'Step ' + at + ' of ' + count;
    };
    var stop = function () {
      if (timer) { window.clearInterval(timer); timer = null; }
      playing.textContent = 'Play';
    };
    var start = function () {
      stop();
      if (at >= count) { show(1, false); }
      playing.textContent = 'Pause';
      timer = window.setInterval(function () {
        show(at + 1, false);
        if (at >= count) { stop(); }
      }, 3000);
    };
    back.addEventListener('click', function () { stop(); show(Math.max(1, at - 1), true); });
    next.addEventListener('click', function () { stop(); show(Math.min(count, at + 1), true); });
    playing.addEventListener('click', function () { if (timer) { stop(); } else { start(); } });

    anim.querySelector('svg').insertAdjacentElement('afterend', bar);
    anim.classList.add('zk-on');
    // It plays once by itself, unless the reader asked for less motion. Then it shows the whole picture, and waits.
    if (still.matches) { show(count, false); } else { show(1, false); start(); }
  }

  /* ---------------- the message diagram: one step open at a time ---------------- */

  var seq = document.querySelector('.seq');
  if (seq) {
    var seqSteps = Array.prototype.slice.call(seq.querySelectorAll('.seq-step'));
    var seqPanels = seqSteps.map(function (step) { return document.getElementById(step.hash.slice(1)); });
    var seqAt = 3; // The bank's signature, which the rest depends on.
    var seqBar = document.createElement('div');
    seqBar.className = 'seq-controls';
    var seqButton = function (label, by) {
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'play';
      button.textContent = label;
      button.addEventListener('click', function () { chooseStep(seqAt + by, 'replace', true); });
      seqBar.appendChild(button);
      return button;
    };
    var seqBack = seqButton('Back', -1);
    var seqNext = seqButton('Next step', 1);

    var openStep = function (index) {
      seqAt = index;
      var used = Array.prototype.map.call(seqPanels[index].querySelectorAll('a[href^="#step-"]'), function (link) { return link.hash; });
      seqSteps.forEach(function (step, i) {
        step.classList.toggle('seq-open', i === index);
        step.classList.toggle('seq-used', used.indexOf(step.hash) >= 0);
        step.setAttribute('aria-expanded', String(i === index));
        step.setAttribute('aria-controls', seqPanels[i].id);
        seqPanels[i].classList.toggle('seq-open', i === index);
      });
      seqBack.disabled = index === 0;
      seqNext.disabled = index === seqSteps.length - 1;
      seqPanels[index].appendChild(seqBar);
      seqPanels[index].querySelectorAll('pre').forEach(function (pre) { if (pre.scrollWidth > pre.clientWidth) { pre.tabIndex = 0; } });
    };

    // The text is beside the step or under it. Either way its start must be on the screen, below the top bar.
    var showText = function () {
      var step = seqSteps[seqAt].getBoundingClientRect();
      var text = seqPanels[seqAt].getBoundingClientRect();
      var top = text.left < step.right ? step.top : text.top;
      if (top < 64 || text.top > window.innerHeight - 200) { window.scrollBy(0, top - 72); }
    };

    // The address follows the open step, so that a reload or a shared link opens it again. A link in the text is a new entry, so that the
    // browser's back button returns from it.
    var setAddress = function (from, how) {
      try {
        if (how === 'push') {
          window.history.replaceState(null, '', seqSteps[from].hash);
          window.history.pushState(null, '', seqSteps[seqAt].hash);
        } else {
          window.history.replaceState(null, '', seqSteps[seqAt].hash);
        }
      } catch (err) {
        /* Some browsers allow only so many changes in a short time. The step is open all the same. */
      }
    };

    var chooseStep = function (index, how, moveFocus) {
      var from = seqAt;
      // The step stays where it is on the screen, although the text of another one above it closes.
      var before = seqSteps[index].getBoundingClientRect().top;
      openStep(index);
      window.scrollBy(0, seqSteps[index].getBoundingClientRect().top - before);
      showText();
      if (moveFocus) {
        var heading = seqPanels[index].querySelector('h3');
        heading.tabIndex = -1;
        heading.focus({ preventScroll: true });
      }
      if (how) { setAddress(from, how); }
    };

    var stepInAddress = function () { return seqSteps.findIndex(function (step) { return step.hash === window.location.hash; }); };
    seq.addEventListener('click', function (e) {
      var link = e.target.closest('a[href^="#step-"]');
      if (!link || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) { return; }
      e.preventDefault();
      var isStep = link.classList.contains('seq-step');
      chooseStep(seqSteps.findIndex(function (step) { return step.hash === link.hash; }), isStep ? 'replace' : 'push', !isStep);
    });
    // If the focus is in the text that now closes, it goes to the text that opens. Browsers clear the focus before this event, so remember
    // where it last went. If the step is open already, the browser alone puts the page where it was.
    var focusInside = false;
    document.addEventListener('focusin', function (e) { focusInside = seq.contains(e.target); });
    window.addEventListener('hashchange', function () {
      var index = stepInAddress();
      if (index >= 0 && index !== seqAt) { chooseStep(index, null, focusInside); }
    });
    seq.classList.add('seq-on');
    openStep(seqAt);
    // So that a link to a step, such as how-it-works.html#step-7, opens it.
    if (stepInAddress() >= 0) { chooseStep(stepInAddress(), null, false); }
  }

  /* ---------------- syntax highlighting ---------------- */

  var CSHARP_KEYWORDS = [
    'abstract', 'as', 'async', 'await', 'base', 'bool', 'break', 'byte', 'case', 'catch', 'char',
    'class', 'const', 'continue', 'default', 'delegate', 'do', 'double', 'else', 'enum', 'event',
    'explicit', 'extern', 'false', 'finally', 'fixed', 'float', 'for', 'foreach', 'get', 'global',
    'goto', 'if', 'implicit', 'in', 'init', 'int', 'interface', 'internal', 'is', 'lock', 'long',
    'namespace', 'new', 'null', 'object', 'operator', 'out', 'override', 'params', 'private',
    'protected', 'public', 'readonly', 'record', 'ref', 'return', 'sealed', 'set', 'short',
    'sizeof', 'stackalloc', 'static', 'string', 'struct', 'switch', 'this', 'throw', 'true', 'try',
    'typeof', 'uint', 'ulong', 'unsafe', 'ushort', 'using', 'var', 'virtual', 'void', 'while', 'yield'
  ];

  var RULES = {
    csharp: [
      { re: /\/\/[^\n]*/y, cls: 'tok-comment' },
      { re: /@?"(?:[^"\\\n]|\\.)*"/y, cls: 'tok-string' },
      { re: /'(?:[^'\\\n]|\\.)*'/y, cls: 'tok-string' },
      { re: new RegExp('\\b(?:' + CSHARP_KEYWORDS.join('|') + ')\\b', 'y'), cls: 'tok-keyword' },
      { re: /\b[A-Z][A-Za-z0-9_]*\b/y, cls: 'tok-type' },
      { re: /\b\d[\d_]*(?:\.\d+)?\b/y, cls: 'tok-number' }
    ],
    bash: [
      { re: /#[^\n]*/y, cls: 'tok-comment' },
      { re: /"(?:[^"\\\n]|\\.)*"/y, cls: 'tok-string' },
      { re: /'[^'\n]*'/y, cls: 'tok-string' },
      { re: /\b(?:dotnet|curl|git|openssl|cd)\b/y, cls: 'tok-keyword' },
      { re: /(?<=\s)--?[A-Za-z][\w-]*/y, cls: 'tok-type' },
      { re: /\b\d[\d_.]*\b/y, cls: 'tok-number' }
    ],
    json: [
      { re: /"(?:[^"\\\n]|\\.)*"(?=\s*:)/y, cls: 'tok-type' },
      { re: /"(?:[^"\\\n]|\\.)*"/y, cls: 'tok-string' },
      { re: /\b(?:true|false|null)\b/y, cls: 'tok-keyword' },
      { re: /-?\b\d+(?:\.\d+)?\b/y, cls: 'tok-number' }
    ]
  };

  function escapeHtml(s) {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function highlight(text, rules) {
    var out = '';
    var plain = '';
    var i = 0;
    while (i < text.length) {
      var matched = false;
      for (var r = 0; r < rules.length; r++) {
        var rule = rules[r];
        rule.re.lastIndex = i;
        var m = rule.re.exec(text);
        if (m && m[0].length > 0) {
          if (plain) { out += escapeHtml(plain); plain = ''; }
          out += '<span class="' + rule.cls + '">' + escapeHtml(m[0]) + '</span>';
          i += m[0].length;
          matched = true;
          break;
        }
      }
      if (!matched) { plain += text[i]; i++; }
    }
    if (plain) { out += escapeHtml(plain); }
    return out;
  }

  function languageOf(codeEl) {
    var cls = codeEl.className || '';
    var m = cls.match(/language-([\w-]+)/);
    return m ? m[1] : 'text';
  }

  var codes = document.querySelectorAll('.codeblock pre > code');
  for (var c = 0; c < codes.length; c++) {
    var lang = languageOf(codes[c]);
    var rules = RULES[lang];
    if (!rules) { continue; }
    try {
      codes[c].innerHTML = highlight(codes[c].textContent, rules);
    } catch (err) {
      /* leave the plain text alone */
    }
  }

  /* ---------------- copy buttons ---------------- */

  var blocks = document.querySelectorAll('.codeblock');
  for (var b = 0; b < blocks.length; b++) {
    (function (block) {
      var head = block.querySelector('.cb-head');
      var pre = block.querySelector('pre');
      if (!head || !pre) { return; }
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'copy';
      button.textContent = 'Copy';
      button.setAttribute('aria-label', 'Copy code to clipboard');
      button.addEventListener('click', function () {
        var text = pre.textContent;
        var done = function () {
          button.textContent = 'Copied';
          window.setTimeout(function () { button.textContent = 'Copy'; }, 1400);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, function () { button.textContent = 'Press Ctrl+C'; });
        } else {
          var ta = document.createElement('textarea');
          ta.value = text;
          document.body.appendChild(ta);
          ta.select();
          try { document.execCommand('copy'); done(); } catch (e) { button.textContent = 'Press Ctrl+C'; }
          document.body.removeChild(ta);
        }
      });
      head.appendChild(button);
    })(blocks[b]);
  }

  /* ---------------- anything that scrolls sideways can be reached with the keyboard ---------------- */

  var wide = document.querySelectorAll('.codeblock pre, .table-wrap');
  for (var w = 0; w < wide.length; w++) {
    if (wide[w].scrollWidth > wide[w].clientWidth) { wide[w].tabIndex = 0; }
  }

  /* ---------------- active section in the nav ---------------- */

  var links = {};
  var navAnchors = document.querySelectorAll('.sidebar a[href^="#"]');
  for (var n = 0; n < navAnchors.length; n++) {
    links[navAnchors[n].getAttribute('href').slice(1)] = navAnchors[n];
  }

  function setActive(id) {
    for (var key in links) {
      if (Object.prototype.hasOwnProperty.call(links, key)) {
        links[key].classList.toggle('active', key === id);
      }
    }
  }

  var targets = document.querySelectorAll('.section');
  if ('IntersectionObserver' in window && targets.length) {
    var visible = {};
    var observer = new IntersectionObserver(function (entries) {
      for (var e = 0; e < entries.length; e++) {
        var id = entries[e].target.id;
        if (entries[e].isIntersecting) { visible[id] = entries[e].boundingClientRect.top; }
        else { delete visible[id]; }
      }
      var best = null;
      var bestTop = Infinity;
      for (var key in visible) {
        if (!Object.prototype.hasOwnProperty.call(visible, key)) { continue; }
        if (!links[key]) { continue; }
        var top = document.getElementById(key).getBoundingClientRect().top;
        if (top < bestTop) { bestTop = top; best = key; }
      }
      if (best) { setActive(best); }
    }, { rootMargin: '-60px 0px -55% 0px', threshold: 0 });

    for (var t = 0; t < targets.length; t++) { observer.observe(targets[t]); }
  }

  if (window.location.hash && links[window.location.hash.slice(1)]) {
    setActive(window.location.hash.slice(1));
  }
})();
