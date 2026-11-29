// The setup link's page: reads the code after #, checks it with the server and fills in Open in Tessh, the QR
// and the code to type. The code never goes in a URL the server sees. Text from the server is set with
// textContent, and the QR is the server's own SVG.
(function () {
  const $ = (sel, root) => (root || document).querySelector(sel);
  const card = $('[data-start]');
  if (card) start();

  async function start() {
    const code = decodeURIComponent(location.hash.slice(1)).trim();
    const missing = (why) => {
      $('[data-why]', card).textContent = why;
      $('[data-why]', card).hidden = !why;
      $('[data-missing]', card).hidden = false;
    };
    if (!code) return missing('');
    let data = {};
    let res;
    try {
      res = await fetch('/start/check', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json', 'x-tessh-owner': '1' },
        body: JSON.stringify({ code }),
      });
      data = await res.json();
    } catch (e) {
      return missing('Couldn’t reach the server. Reload to try again.');
    }
    if (!res.ok) return missing(data.message || 'That setup link isn’t right.');
    $('[data-open]', card).href = data.link;
    $('[data-code]', card).textContent = data.code;
    // The SVG is made by this server from the link above; nothing typed reaches it unescaped.
    $('[data-qr]', card).innerHTML = data.qr;
    const local = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname);
    $('[data-localhost]', card).hidden = !local;
    $('[data-ready]', card).hidden = false;
  }

  document.querySelectorAll('[data-copy]').forEach((b) => {
    b.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(b.dataset.copy);
        const label = b.querySelector('span');
        if (label) { const was = label.textContent; label.textContent = 'Copied'; setTimeout(() => { label.textContent = was; }, 1500); }
      } catch (e) { /* no clipboard: the command is on screen */ }
    });
  });
})();
