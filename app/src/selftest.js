// Only with --selftest: open every page the way a person would, and report anything that goes wrong.
(() => {
  const errors = [], pages = {};
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  addEventListener('error', e => errors.push(`script: ${e.message} (${e.filename}:${e.lineno})`));
  addEventListener('unhandledrejection', e => errors.push(`promise: ${e.reason && e.reason.stack || e.reason}`));
  document.addEventListener('securitypolicyviolation', e => errors.push(`blocked by policy: ${e.violatedDirective} ${e.blockedURI}`));
  const text = q => [...document.querySelectorAll(q)].map(x => x.textContent.trim());
  const settle = async name => {
    const t = performance.now();
    await sleep(150);
    while (document.querySelector('#main .loading') && performance.now() - t < 60000) await sleep(50);
    if (document.querySelector('#main .loading')) errors.push(`${name}: still loading after a minute`);
    const main = document.querySelector('#main');
    pages[name] = {ms: Math.round(performance.now() - t), text: main.innerText.length};
    if (main.innerText.length < 40) errors.push(`${name}: nothing on the page`);
  };
  addEventListener('load', async () => {
    let info = null;
    try {
      const seen = new Set();
      new MutationObserver(() => text('.toast.err').forEach(t => { if (!seen.has(t)) { seen.add(t); errors.push(`message: ${t}`); } }))
        .observe(document.querySelector('#toasts'), {childList: true});
      info = await window.pywebview.api.info();
      await sleep(1500);
      const done = document.querySelector('#modalBox .acts button');  // first launch: the theme picker
      if (document.querySelector('#modal.show') && done) done.click();
      for (const [tab] of TABS) { go(tab); await settle(tab); }
      for (const sub of ['scan', 'results', 'reports', 'sched', 'excl']) { go('scan', sub); await settle(`scan/${sub}`); }
      for (const sub of ['win', 'remote', 'cam']) { go('privacy', sub); await settle(`privacy/${sub}`); }
      go('dash'); await settle('dash again');
      await document.fonts.ready;
      if (![...document.fonts].some(f => f.family.includes('Orbitron') && f.status === 'loaded')) errors.push('the fonts did not load');
      if (text('#topAdmin')[0] !== 'Admin') errors.push('not running as administrator');
    } catch (e) { errors.push(`selftest: ${e && e.stack || e}`); }
    await window.__TAURI_INTERNALS__.invoke('selftest_done', {result: {ok: !errors.length, version: info && info.version, errors, pages}});
  });
})();
