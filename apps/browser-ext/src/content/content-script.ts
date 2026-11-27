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
