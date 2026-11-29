// Opens a page locked by scripts/gate.mjs: Argon2id turns the username and password
// into a key, then WebCrypto decrypts the page with AES-256-GCM.
(() => {
  'use strict';

  const payload = JSON.parse(document.getElementById('gate-payload').textContent);
  // Sites under one origin (g1lligan.github.io and /life/) each keep their own saved key.
  const SAVED_KEY = `site-unlock:${payload.site}`;
  const form = document.getElementById('gate-form');
  const error = document.getElementById('gate-error');
  const button = form.querySelector('button');

  const fromBase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
  const toBase64 = (bytes) => btoa(String.fromCharCode(...bytes));

  async function decrypt(rawKey) {
    const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
    const page = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(payload.iv) }, key, fromBase64(payload.ct));
    return new TextDecoder().decode(page);
  }

  // document.open() is ignored while the login page is still being parsed, and document.write()
  // would then append to it instead of replacing it. A saved key can decrypt that fast, so wait.
  function showPage(html) {
    const swap = () => {
      document.open();
      document.write(html);
      document.close();
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', swap, { once: true });
    else swap();
  }

  // Every page in a build shares one key, so the key saved for this tab opens the
  // next page without asking again. It's gone when the tab closes.
  async function unlockWithSavedKey() {
    try {
      const saved = JSON.parse(sessionStorage.getItem(SAVED_KEY));
      if (!saved || saved.salt !== payload.kdf.salt) return false;
      showPage(await decrypt(fromBase64(saved.key)));
      return true;
    } catch {
      return false;
    }
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    error.hidden = true;
    button.disabled = true;
    button.textContent = 'Unlocking…';
    try {
      const { kdf } = payload;
      // Same bytes as secretFrom() in scripts/gate.mjs.
      const username = form.elements.username.value.trim().toLowerCase();
      const secret = `${username}\u0000${form.elements.password.value}`.normalize('NFC');
      const rawKey = await hashwasm.argon2id({
        password: new TextEncoder().encode(secret),
        salt: fromBase64(kdf.salt),
        iterations: kdf.t,
        parallelism: kdf.p,
        memorySize: kdf.m,
        hashLength: 32,
        outputType: 'binary',
      });
      const page = await decrypt(rawKey);
      try {
        sessionStorage.setItem(SAVED_KEY, JSON.stringify({ salt: kdf.salt, key: toBase64(rawKey) }));
      } catch {
        // Storage is blocked: this page still opens, the next one asks again.
      }
      showPage(page);
    } catch {
      error.hidden = false;
      button.disabled = false;
      button.textContent = 'Unlock';
      form.elements.password.select();
    }
  });

  unlockWithSavedKey().then((unlocked) => {
    if (!unlocked) {
      form.hidden = false;
      form.elements.username.focus();
    }
  });
})();
