//! ARCA Browser Content Script.
//!
//! Enforces non-negotiable security boundaries:
//! - ZERO autofill on page load (explicit user action ONLY).
//! - Strict DOM visibility checks (prevents clickjacking / invisible honeypot harvesting).
//! - Cross-origin iframe isolation.
//! - Native prototype property setter dispatch for modern reactive frameworks (React, Vue, Angular).

// Checks if an HTMLInputElement is genuinely visible in the DOM
function isElementVisible(el: HTMLElement): boolean {
  if (!el.isConnected || el.offsetParent === null) {
    return false;
  }

  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) {
    return false;
  }

  const style = window.getComputedStyle(el);
  if (
    style.visibility === 'hidden' ||
    style.display === 'none' ||
    parseFloat(style.opacity) <= 0.05
  ) {
    return false;
  }

  if (el.getAttribute('aria-hidden') === 'true') {
    return false;
  }

  return true;
}

// Dispatches native setter and input/change events to notify framework state listeners
function setInputValue(input: HTMLInputElement, value: string) {
  const nativeSetter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype,
    'value'
  )?.set;

  if (nativeSetter) {
    nativeSetter.call(input, value);
  } else {
    input.value = value;
  }

  input.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
  input.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
}

// Searches DOM for username and password fields and fills them
function fillCredentials(username: string, password?: string): boolean {
  // Guard against cross-origin iframe attacks
  try {
    if (window.self !== window.top && window.location.origin !== window.top?.location.origin) {
      return false;
    }
  } catch {
    // Cross-origin access threw DOMException -> definitely an untrusted cross-origin iframe
    return false;
  }

  const inputs = Array.from(document.querySelectorAll<HTMLInputElement>('input'));
  const visibleInputs = inputs.filter(isElementVisible);

  let filledPassword = false;
  let filledUsername = false;

  // 1. Locate primary visible password field
  const passwordInputs = visibleInputs.filter((i) => i.type === 'password');
  const targetPasswordInput = passwordInputs[0];

  if (targetPasswordInput && password) {
    setInputValue(targetPasswordInput, password);
    filledPassword = true;
  }

  // 2. Locate username / email / text field preceding or associated with the password field
  if (username) {
    const usernameInputs = visibleInputs.filter((i) => {
      const type = (i.type || 'text').toLowerCase();
      const autocomplete = (i.autocomplete || '').toLowerCase();
      const name = (i.name || '').toLowerCase();
      const id = (i.id || '').toLowerCase();

      return (
        type === 'text' ||
        type === 'email' ||
        type === 'tel' ||
        autocomplete.includes('username') ||
        autocomplete.includes('email') ||
        name.includes('user') ||
        name.includes('email') ||
        name.includes('login') ||
        id.includes('user') ||
        id.includes('email') ||
        id.includes('login')
      );
    });

    if (usernameInputs.length > 0) {
      setInputValue(usernameInputs[0], username);
      filledUsername = true;
    }
  }

  return filledPassword || filledUsername;
}

// Message receiver from popup or background service worker
chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  if (request.action === 'autofill') {
    const success = fillCredentials(request.username, request.password);
    sendResponse({ success });
    return true;
  }
});

// Shortcut fallback listener for Ctrl+Shift+L / Cmd+Shift+L
window.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'l') {
    chrome.runtime.sendMessage({ action: 'autofill_active_tab' });
  }
});

// Clean Swiss-minimalist Save/Update Credential prompt on form submission
function showSavePrompt(username: string, password: string) {
  const existing = document.getElementById('arca-save-prompt-host');
  if (existing) existing.remove();

  const host = document.createElement('div');
  host.id = 'arca-save-prompt-host';
  host.style.cssText = 'position:fixed;top:14px;right:14px;z-index:2147483647;';
  const shadow = host.attachShadow({ mode: 'closed' });

  const card = document.createElement('div');
  card.style.cssText =
    'width:290px;background:#0f0f10;color:#fafafa;border:1px solid #2e2e32;border-radius:6px;padding:12px 14px;font-family:system-ui,-apple-system,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,0.35);display:flex;flex-direction:column;gap:8px;font-size:12px;';

  const title = document.createElement('div');
  title.style.cssText = 'font-weight:600;font-size:12px;display:flex;justify-content:space-between;align-items:center;';
  title.textContent = 'Save login to ARCA?';

  const info = document.createElement('div');
  info.style.cssText = 'font-size:11px;color:#a1a1aa;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;';
  info.textContent = `${window.location.hostname}${username ? ` · ${username}` : ''}`;

  const statusEl = document.createElement('div');
  statusEl.style.cssText = 'font-size:11px;color:#a1a1aa;display:none;';

  const actions = document.createElement('div');
  actions.style.cssText = 'display:flex;gap:8px;margin-top:2px;';

  const saveBtn = document.createElement('button');
  saveBtn.type = 'button';
  saveBtn.textContent = 'Save to Vault';
  saveBtn.style.cssText =
    'flex:1;padding:6px 10px;border:none;border-radius:4px;background:#fafafa;color:#0f0f10;font-size:11px;font-weight:600;cursor:pointer;';

  const dismissBtn = document.createElement('button');
  dismissBtn.type = 'button';
  dismissBtn.textContent = 'Dismiss';
  dismissBtn.style.cssText =
    'padding:6px 10px;border:1px solid #3f3f46;border-radius:4px;background:transparent;color:#d4d4d8;font-size:11px;cursor:pointer;';

  const cleanup = () => {
    host.remove();
  };

  dismissBtn.addEventListener('click', cleanup);

  saveBtn.addEventListener('click', () => {
    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';
    chrome.runtime.sendMessage(
      {
        action: 'save_login',
        url: window.location.href,
        username,
        password,
        title: document.title || window.location.hostname,
      },
      (res) => {
        if (res?.success) {
          statusEl.style.display = 'block';
          statusEl.style.color = '#4ade80';
          statusEl.textContent = res.updated ? 'Updated in ARCA Vault.' : 'Saved to ARCA Vault.';
          actions.style.display = 'none';
          setTimeout(cleanup, 1800);
        } else if (res?.locked) {
          statusEl.style.display = 'block';
          statusEl.style.color = '#fbbf24';
          statusEl.textContent = 'ARCA Vault is locked. Unlock Desktop to save.';
          saveBtn.disabled = false;
          saveBtn.textContent = 'Open ARCA Desktop';
          saveBtn.onclick = () => {
            chrome.runtime.sendMessage({ action: 'focus_desktop' });
          };
        } else {
          statusEl.style.display = 'block';
          statusEl.style.color = '#f87171';
          statusEl.textContent = res?.error || 'Failed to save credential.';
          saveBtn.disabled = false;
          saveBtn.textContent = 'Retry';
        }
      },
    );
  });

  actions.appendChild(saveBtn);
  actions.appendChild(dismissBtn);
  card.appendChild(title);
  card.appendChild(info);
  card.appendChild(statusEl);
  card.appendChild(actions);
  shadow.appendChild(card);
  document.documentElement.appendChild(host);

  setTimeout(cleanup, 20000);
}

document.addEventListener(
  'submit',
  (event) => {
    const form = event.target as HTMLFormElement | null;
    if (!form || !(form instanceof HTMLFormElement)) return;
    const inputs = Array.from(form.querySelectorAll<HTMLInputElement>('input')).filter(isElementVisible);
    const pwInput = inputs.find((i) => i.type === 'password' && i.value.length > 0);
    if (!pwInput) return;

    const userInput = inputs.find((i) => i !== pwInput && (i.type === 'text' || i.type === 'email' || i.type === 'tel'));
    showSavePrompt(userInput?.value?.trim() || '', pwInput.value);
  },
  true,
);
