/**
 * PromptGuard — Chrome Extension Content Script
 *
 * Injected into ChatGPT, Claude, Gemini, Mistral Le Chat, Groq, and Cohere Coral.
 * Intercepts prompt submissions, sends them to the local PromptGuard gateway
 * (http://localhost:8000) for 4-stage pipeline inspection, and shows an inline
 * security overlay with the verdict (ALLOW / REDACT / BLOCK).
 *
 * On Claude.ai this script runs in the MAIN world alongside claude_bridge.js,
 * which provides ProseMirror-compatible text read/write helpers.
 */

(function () {
  'use strict';

  const GATEWAY_URL = 'http://localhost:8000';
  const STORAGE_KEY = 'promptguard_enabled';

  let isEnabled = true;
  let isProcessing = false;
  let overlayEl = null;
  let bypassInterception = false;
  let listenersAttached = false;
  let pendingAttachments = [];
  let replayingSanitizedFileChange = false;
  // Track in-progress FileReader promises so handleInterception can await them
  let pendingReadPromises = [];

  function handlePromptGuardOverlayEvent(event) {
    const target = event.target?.closest?.('#pg-close-btn, #pg-cancel-btn, #pg-backdrop, [data-pg-download]');
    if (!target) return;
    const overlay = target.closest('.promptguard-overlay');
    const actions = overlay?.__promptGuardErrorActions;
    if (!actions) return;

    // The page-level send guard can be left active while a warning is shown.
    // Stop these overlay events at window capture so the guard cannot swallow
    // the click before the extension's controls receive it.
    if (event.type !== 'click') {
      event.stopImmediatePropagation();
      return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
    if (target.matches('[data-pg-download]')) {
      actions.download(Number(target.getAttribute('data-pg-download')));
    } else {
      actions.dismiss();
    }
  }

  ['pointerdown', 'pointerup', 'mousedown', 'mouseup', 'click'].forEach((type) => {
    window.addEventListener(type, handlePromptGuardOverlayEvent, true);
  });

  // Install the file guard at document_start, before the app can register its
  // own upload handlers. File inputs are used before the composer listeners
  // below are attached, so a later document-level capture listener can be too
  // late for frameworks that observe changes on window.
  window.addEventListener('input', (e) => {
    const input = e.target;
    if (replayingSanitizedFileChange || !isEnabled || !input || input.type !== 'file') return;
    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();
  }, true);

  window.addEventListener('change', (e) => {
    const input = e.target;
    if (!input || input.type !== 'file' || !input.files || input.files.length === 0) return;
    if (replayingSanitizedFileChange) {
      addFiles(input.files);
      return;
    }
    if (!isEnabled) return;
    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();
    void inspectAndReplayFiles(input, input.files);
  }, true);

  // Storage API may not be available in MAIN world — wrap safely
  try {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get([STORAGE_KEY], (result) => {
        isEnabled = result[STORAGE_KEY] !== false;
      });
    }
  } catch (e) { /* MAIN world — no chrome.storage access */ }

  // Listen for toggle messages from popup
  try {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
      chrome.runtime.onMessage.addListener((msg) => {
        if (msg.type === 'TOGGLE_PROGUARD' || msg.type === 'TOGGLE_PROMPTGUARD') {
          isEnabled = msg.enabled;
          // Relay the toggle to fetch_interceptor.js running in MAIN world.
          // chrome.runtime messages are only delivered to ISOLATED world;
          // postMessage is the only reliable ISOLATED→MAIN cross-world channel.
          window.postMessage({ type: '__promptguard_toggle', enabled: msg.enabled }, '*');
        }
        if (msg.type === 'GET_STATUS') {
          chrome.runtime.sendMessage({
            type: 'STATUS_RESPONSE',
            enabled: isEnabled,
            site: detectSite(),
            processing: isProcessing,
          });
        }
      });
    }
  } catch (e) { /* MAIN world — no chrome.runtime access */ }

  // In MAIN world, listen for toggle via postMessage (cross-world safe).
  // CustomEvents are NOT shared between ISOLATED and MAIN worlds.
  window.addEventListener('message', (e) => {
    if (e.source !== window) return;
    const data = e.data;
    if (!data || typeof data !== 'object') return;

    // Toggle relayed from MAIN world fetch_interceptor.js or from the ISOLATED
    // world's own onMessage handler (self-relay for same-world listeners)
    if (data.type === '__promptguard_toggle' && typeof data.enabled === 'boolean') {
      isEnabled = data.enabled;
    }

    // MAIN-world fetch interception cannot reliably call localhost directly:
    // the LLM page's CSP and CORS policy applies there. Perform gateway calls
    // in this isolated content-script world, where the extension host
    // permission applies, then return the inspection result across the bridge.
    if (data.type === '__promptguard_inspect_request' && typeof data.requestId === 'string') {
      const requestId = data.requestId;
      const prompt = typeof data.prompt === 'string' ? data.prompt : '';
      const attachments = Array.isArray(data.attachments) ? data.attachments : [];
      chrome.runtime.sendMessage({
        type: 'PROMPTGUARD_INSPECT',
        prompt,
        attachments: attachments.map(({ filename, content_base64, mime_type }) => ({ filename, content_base64, mime_type })),
      }).then((result) => {
        window.postMessage({ type: '__promptguard_inspect_response', requestId, result }, '*');
      }).catch(() => {
        window.postMessage({ type: '__promptguard_inspect_response', requestId, result: null }, '*');
      });
    }

    // Overlay notifications from fetch_interceptor.js (MAIN world).
    // CustomEvents fired in MAIN world are invisible to ISOLATED world listeners,
    // so fetch_interceptor.js re-dispatches them via postMessage.
    if (data.type === '__promptguard_fetch_blocked') {
      const reasons = (data.reasons) || ['Request blocked by security policy'];
      showFetchOverlay('BLOCK', '', '', reasons);
    }
    if (data.type === '__promptguard_fetch_redacted') {
      const reasons = data.reasons || ['Sensitive data was detected and redacted'];
      showFetchOverlay('REDACT', data.original || '', data.redacted || '', reasons);
    }
  });

  /* =========================================
     FETCH INTERCEPTOR EVENT LISTENERS
     Listen for postMessage events from fetch_interceptor.js (MAIN world).
     CustomEvents fired in MAIN world do NOT reach ISOLATED world listeners —
     the consolidated window.addEventListener('message', ...) handler above
     already processes '__promptguard_fetch_blocked' and '__promptguard_fetch_redacted'.
     ========================================= */

  /**
   * Show an overlay notification triggered by the fetch interceptor.
   * Unlike handleInterception overlays, these are informational —
   * the fetch has already been modified/blocked at the network level.
   */
  function showFetchOverlay(action, originalPrompt, redactedPrompt, reasons) {
    removeOverlay();

    const iconMap = { ALLOW: '✅', REDACT: '🟡', BLOCK: '🔴' };
    const titleMap = {
      ALLOW: 'Prompt Approved — No Threats Detected',
      REDACT: 'Sensitive Data Detected — Automatically Redacted',
      BLOCK: 'Security Threat Detected — Blocked',
    };
    const classMap = { ALLOW: 'pg-allow', REDACT: 'pg-redact', BLOCK: 'pg-block' };

    overlayEl = document.createElement('div');
    overlayEl.className = 'promptguard-overlay';
    overlayEl.id = 'promptguard-overlay';

    const reasonsHtml = reasons.map(r =>
      `<div class="pg-reason">• ${escapeHtml(r)}</div>`
    ).join('');

    let comparisonHtml = '';
    if (action === 'REDACT' && originalPrompt) {
      comparisonHtml = `
        <div class="pg-comparison">
          <div class="pg-compare-col">
            <div class="pg-compare-label">Original (Blocked)</div>
            <div class="pg-compare-text pg-original">${escapeHtml(originalPrompt.substring(0, 500))}</div>
          </div>
          <div class="pg-compare-col">
            <div class="pg-compare-label">Sent to LLM (Sanitized)</div>
            <div class="pg-compare-text pg-sanitized">${escapeHtml(redactedPrompt.substring(0, 500))}</div>
          </div>
        </div>
      `;
    }

    overlayEl.innerHTML = `
      <div class="pg-overlay-backdrop" id="pg-backdrop"></div>
      <div class="pg-overlay-card ${classMap[action]}">
        <div class="pg-overlay-header">
          <div class="pg-overlay-icon">${iconMap[action]}</div>
          <div>
            <div class="pg-overlay-title">${titleMap[action]}</div>
            <div class="pg-overlay-badge ${classMap[action]}">${action}</div>
          </div>
          <button class="pg-close-btn" id="pg-close-btn">✕</button>
        </div>
        <div class="pg-overlay-body">
          ${reasonsHtml}
          ${comparisonHtml}
        </div>
        <div class="pg-overlay-footer">
          <button class="pg-btn pg-btn-cancel" id="pg-cancel-btn">Dismiss</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlayEl);

    document.getElementById('pg-close-btn')?.addEventListener('click', removeOverlay);
    document.getElementById('pg-backdrop')?.addEventListener('click', removeOverlay);
    document.getElementById('pg-cancel-btn')?.addEventListener('click', removeOverlay);

    // Auto-dismiss after 8 seconds for REDACT notifications
    if (action === 'REDACT') {
      setTimeout(removeOverlay, 8000);
    }
  }

  /* =========================================
     MEDIA & ATTACHMENT CAPTURE
     ========================================= */

  function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  function readFileAsBase64(file) {
    return new Promise((resolve) => {
      if (!file) return resolve(null);
      // Safety limit: 25MB
      if (file.size > 25 * 1024 * 1024) {
        console.warn(`[PromptGuard] File "${file.name}" exceeds 25MB limit, skipping base64 encoding.`);
        return resolve(null);
      }
      const reader = new FileReader();
      reader.onload = () => {
        resolve({
          filename: file.name || 'unnamed_attachment',
          content_base64: reader.result, // "data:image/png;base64,..."
          mime_type: file.type || 'application/octet-stream',
          size: file.size || 0,
          timestamp: Date.now(),
        });
      };
      reader.onerror = (err) => {
        console.warn(`[PromptGuard] Error reading file "${file.name}":`, err);
        resolve(null);
      };
      reader.readAsDataURL(file);
    });
  }

  async function addFiles(fileList) {
    if (!fileList || fileList.length === 0) return;
    const promises = [];
    for (let i = 0; i < fileList.length; i++) {
      const file = fileList[i];
      if (file && typeof file === 'object') {
        // Prevent duplicate file entries by filename & size
        const exists = pendingAttachments.some(
          (a) => a.filename === file.name && a.size === file.size
        );
        if (!exists) {
          promises.push(readFileAsBase64(file));
        }
      }
    }
    if (promises.length === 0) return;

    // Register this batch so handleInterception can await completion
    const batchPromise = Promise.all(promises).then((results) => {
      for (const res of results) {
        if (res && res.content_base64) {
          // Another path may have recorded this attachment while FileReader
          // was running (for example, immediately after replaying sanitized
          // bytes into the site's file input). Recheck at insertion time to
          // avoid adding a second copy after the asynchronous read completes.
          const alreadyRecorded = pendingAttachments.some(
            (a) => a.filename === res.filename && a.size === res.size
          );
          if (alreadyRecorded) continue;
          pendingAttachments.push(res);
          console.log(`[PromptGuard] Captured file attachment: ${res.filename} (${formatBytes(res.size)}, ${res.mime_type})`);
        }
      }
    });
    pendingReadPromises.push(batchPromise);
    await batchPromise;
    // Clean up resolved promises
    pendingReadPromises = pendingReadPromises.filter((p) => p !== batchPromise);
  }

  function getActiveAttachments() {
    // Prune attachments older than 15 minutes
    const cutoff = Date.now() - 15 * 60 * 1000;
    pendingAttachments = pendingAttachments.filter((a) => a.timestamp > cutoff);
    return [...pendingAttachments];
  }

  function clearAttachments() {
    pendingAttachments = [];
  }


  /* =========================================
     SITE DETECTION
     ========================================= */

  function detectSite() {
    const host = window.location.hostname;
    if (host.includes('chatgpt.com') || host.includes('chat.openai.com')) return 'chatgpt';
    if (host.includes('claude.ai')) return 'claude';
    if (host.includes('gemini.google.com')) return 'gemini';
    if (host.includes('chat.mistral.ai')) return 'mistral';
    if (host.includes('groq.com')) return 'groq';
    if (host.includes('coral.cohere.com')) return 'cohere';
    return 'unknown';
  }

  /* =========================================
     PROMPT EXTRACTION
     ========================================= */

  function getPromptText() {
    const site = detectSite();

    if (site === 'chatgpt') {
      // ChatGPT can use #prompt-textarea (as textarea or contenteditable div/container),
      // ProseMirror/Lexical editor, or nested input elements.
      const selectors = [
        '#prompt-textarea',
        '#prompt-textarea [contenteditable="true"]',
        '#prompt-textarea p',
        '[contenteditable="true"][role="textbox"]',
        '.ProseMirror[contenteditable="true"]',
        '[contenteditable="true"][data-placeholder]',
        'form [contenteditable="true"]',
        '#thread-form [contenteditable="true"]',
        'textarea#prompt-textarea',
        'textarea[data-id="root"]',
        'textarea[placeholder]',
        '[contenteditable="true"]',
        'textarea',
      ];

      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (!el) continue;

        if (el.tagName === 'TEXTAREA' && typeof el.value === 'string') {
          const val = el.value.trim();
          if (val) return val;
        }

        let text = '';
        if (el.tagName === 'TEXTAREA') {
          text = el.value || '';
        } else {
          // Clone element to safely remove any placeholder elements before reading text
          const clone = el.cloneNode(true);
          const placeholders = clone.querySelectorAll('.placeholder, [class*="placeholder"], [data-placeholder]');
          placeholders.forEach((p) => p.remove());
          text = clone.innerText || clone.textContent || '';
        }

        if (text && text.trim()) {
          return text.trim();
        }
      }
    }

    if (site === 'claude') {
      // Use the Claude bridge if available (MAIN world)
      if (window.__promptguard_claude) {
        return window.__promptguard_claude.getText();
      }
      // Fallback: direct DOM query with broad selectors
      const selectors = [
        '.ProseMirror[contenteditable="true"]',
        '[data-placeholder][contenteditable="true"]',
        '[role="textbox"][contenteditable="true"]',
        'fieldset [contenteditable="true"]',
        '[contenteditable="true"]',
      ];
      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (el) {
          const text = el.innerText || el.textContent || '';
          if (text.trim()) return text;
        }
      }
    }

    if (site === 'gemini') {
      // Gemini uses a rich text editor with contenteditable
      const selectors = [
        '.ql-editor[contenteditable="true"]',
        '[contenteditable="true"][aria-label*="prompt"]',
        '[contenteditable="true"][aria-label*="Enter"]',
        '.text-input-field [contenteditable="true"]',
        'rich-textarea [contenteditable="true"]',
        '[contenteditable="true"]',
      ];
      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (el) {
          const text = el.innerText || el.textContent || '';
          if (text.trim()) return text;
        }
      }
    }

    if (site === 'mistral') {
      // Mistral Le Chat uses a textarea or contenteditable
      const selectors = [
        'textarea[placeholder]',
        '[contenteditable="true"][role="textbox"]',
        '[contenteditable="true"]',
      ];
      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (el) {
          const text = el.value || el.innerText || el.textContent || '';
          if (text.trim()) return text;
        }
      }
    }

    if (site === 'groq') {
      // Groq uses a textarea
      const selectors = [
        'textarea[placeholder]',
        '#chat-input',
        'textarea',
      ];
      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (el) {
          const text = el.value || el.innerText || '';
          if (text.trim()) return text;
        }
      }
    }

    if (site === 'cohere') {
      // Cohere Coral uses a textarea or contenteditable
      const selectors = [
        'textarea[placeholder]',
        '[contenteditable="true"][role="textbox"]',
        '[contenteditable="true"]',
        'textarea',
      ];
      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (el) {
          const text = el.value || el.innerText || el.textContent || '';
          if (text.trim()) return text;
        }
      }
    }

    return '';
  }

  function clearPromptInput() {
    const site = detectSite();

    if (site === 'chatgpt') {
      const selectors = [
        '#prompt-textarea',
        '[contenteditable="true"][role="textbox"]',
        '#prompt-textarea [contenteditable="true"]',
        'textarea#prompt-textarea',
        'textarea',
      ];
      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (el) {
          if (el.tagName === 'TEXTAREA') {
            const nativeSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
            if (nativeSetter) {
              nativeSetter.call(el, '');
            } else {
              el.value = '';
            }
          } else {
            el.innerHTML = '';
            el.innerText = '';
          }
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
          break;
        }
      }
    }

    if (site === 'claude' && window.__promptguard_claude) {
      window.__promptguard_claude.clear();
    }

    // Generic clear for other sites
    if (['gemini', 'mistral', 'groq', 'cohere'].includes(site)) {
      const textarea = document.querySelector('textarea');
      if (textarea) {
        const nativeSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
        if (nativeSetter) {
          nativeSetter.call(textarea, '');
          textarea.dispatchEvent(new Event('input', { bubbles: true }));
        } else {
          textarea.value = '';
        }
        return;
      }
      const editable = document.querySelector('[contenteditable="true"]');
      if (editable) {
        editable.innerText = '';
        editable.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }
  }

  function setPromptText(text) {
    const site = detectSite();

    if (site === 'chatgpt') {
      const selectors = [
        '#prompt-textarea',
        '[contenteditable="true"][role="textbox"]',
        '#prompt-textarea [contenteditable="true"]',
        '.ProseMirror[contenteditable="true"]',
        'textarea#prompt-textarea',
        'textarea',
      ];
      for (const sel of selectors) {
        const el = document.querySelector(sel);
        if (el) {
          if (el.tagName === 'TEXTAREA') {
            const nativeSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
            if (nativeSetter) {
              nativeSetter.call(el, text);
            } else {
              el.value = text;
            }
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
          } else {
            el.focus();
            try {
              const selObj = window.getSelection();
              const range = document.createRange();
              range.selectNodeContents(el);
              selObj.removeAllRanges();
              selObj.addRange(range);
              document.execCommand('insertText', false, text);
            } catch (e) {
              el.innerText = text;
            }
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
          }
          break;
        }
      }
    }

    if (site === 'claude') {
      if (window.__promptguard_claude) {
        window.__promptguard_claude.setText(text);
      } else {
        // Fallback: direct DOM manipulation
        const editable = document.querySelector('.ProseMirror[contenteditable="true"]')
          || document.querySelector('[contenteditable="true"]');
        if (editable) {
          editable.focus();
          const sel = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(editable);
          sel.removeAllRanges();
          sel.addRange(range);
          document.execCommand('insertText', false, text);
        }
      }
    }

    // Generic set for other sites
    if (['gemini', 'mistral', 'groq', 'cohere'].includes(site)) {
      const textarea = document.querySelector('textarea');
      if (textarea) {
        const nativeSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
        if (nativeSetter) {
          nativeSetter.call(textarea, text);
          textarea.dispatchEvent(new Event('input', { bubbles: true }));
        } else {
          textarea.value = text;
          textarea.dispatchEvent(new Event('input', { bubbles: true }));
        }
        return;
      }
      const editable = document.querySelector('[contenteditable="true"]');
      if (editable) {
        editable.focus();
        const sel = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(editable);
        sel.removeAllRanges();
        sel.addRange(range);
        document.execCommand('insertText', false, text);
      }
    }
  }

  /* =========================================
     SEND BUTTON DETECTION
     ========================================= */

  function getSendButton() {
    const site = detectSite();

    if (site === 'chatgpt') {
      const primary = document.querySelector('[data-testid="send-button"]')
        || document.querySelector('[data-testid="fruitjuice-send-button"]')
        || document.querySelector('button[data-testid*="send"]')
        || document.querySelector('button[aria-label="Send prompt"]')
        || document.querySelector('button[aria-label="Send message"]')
        || document.querySelector('button[aria-label="Send"]')
        || document.querySelector('button[aria-label*="Send"]')
        || document.querySelector('button[aria-label*="send"]')
        || document.querySelector('#prompt-textarea + button')
        || document.querySelector('#prompt-textarea ~ button')
        || document.querySelector('form button[type="submit"]')
        || document.querySelector('form button:not([disabled])');

      if (primary) return primary;

      const composerButtons = document.querySelectorAll('form button, #thread-form button, [class*="composer"] button');
      for (const b of composerButtons) {
        const label = (b.getAttribute('aria-label') || '').toLowerCase();
        const testid = (b.getAttribute('data-testid') || '').toLowerCase();
        if (label.includes('mic') || label.includes('voice') || label.includes('attach') || label.includes('file') || label.includes('upload') ||
            testid.includes('mic') || testid.includes('voice') || testid.includes('attach') || testid.includes('speech')) {
          continue;
        }
        return b;
      }
      return null;
    }

    if (site === 'claude') {
      if (window.__promptguard_claude) {
        return window.__promptguard_claude.getSendButton();
      }
      // Fallback
      return document.querySelector('button[aria-label="Send Message"]')
        || document.querySelector('button[aria-label="Send message"]')
        || document.querySelector('button[aria-label="Send"]')
        || document.querySelector('fieldset button:last-of-type');
    }

    if (site === 'gemini') {
      return document.querySelector('button[aria-label="Send message"]')
        || document.querySelector('button[aria-label="Send"]')
        || document.querySelector('.send-button')
        || document.querySelector('button[mat-icon-button][aria-label*="Send"]')
        || document.querySelector('button.send-button');
    }

    if (site === 'mistral') {
      return document.querySelector('button[aria-label="Send"]')
        || document.querySelector('button[aria-label="Send message"]')
        || document.querySelector('button[type="submit"]')
        || document.querySelector('form button:last-of-type');
    }

    if (site === 'groq') {
      return document.querySelector('button[aria-label="Send"]')
        || document.querySelector('button[aria-label="Send message"]')
        || document.querySelector('button[type="submit"]')
        || document.querySelector('form button:last-of-type');
    }

    if (site === 'cohere') {
      return document.querySelector('button[aria-label="Send"]')
        || document.querySelector('button[aria-label="Send message"]')
        || document.querySelector('button[type="submit"]')
        || document.querySelector('form button:last-of-type');
    }

    return null;
  }

  /* =========================================
     GATEWAY INSPECTION
     ========================================= */

  async function inspectPrompt(promptText, attachments = []) {
    try {
      return await chrome.runtime.sendMessage({
        type: 'PROMPTGUARD_INSPECT',
        prompt: promptText || '',
        attachments: (attachments || []).map((a) => ({
          filename: a.filename,
          content_base64: a.content_base64,
          mime_type: a.mime_type,
        })),
      });
    } catch (err) {
      console.error('[PromptGuard] Gateway inspection failed:', err);
      return null;
    }
  }

  function replaceInputFiles(input, files) {
    if (!input) return false;
    try {
      const transfer = new DataTransfer();
      files.forEach((file) => transfer.items.add(file));
      input.files = transfer.files;
      replayingSanitizedFileChange = true;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      setTimeout(() => { replayingSanitizedFileChange = false; }, 0);
      return true;
    } catch (err) {
      console.error('[PromptGuard] Could not replace selected files:', err);
      replayingSanitizedFileChange = false;
      return false;
    }
  }

  function clearInputFiles(input) {
    if (!input) return;
    try {
      input.value = '';
      input.files = new DataTransfer().files;
    } catch (_) {}
  }

  function fileFromDataUri(dataUri, filename, fallbackType) {
    const comma = dataUri.indexOf(',');
    if (comma < 0) throw new Error('Sanitized attachment has an invalid data URI');
    const metadata = dataUri.slice(0, comma);
    const mime = (metadata.match(/^data:([^;]+)/) || [])[1] || fallbackType || 'application/octet-stream';
    const binary = atob(dataUri.slice(comma + 1));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return new File([bytes], filename, { type: mime, lastModified: Date.now() });
  }

  function rememberInspectedAttachments(serialized, sensitiveFilenames, sanitizedByName) {
    const latestByName = new Map(serialized.map((item) => [item.filename, item]));
    const items = [...latestByName.values()];
    const names = new Set(items.map((item) => item.filename));
    // The site may clear input.files as soon as it has copied the upload into
    // its own composer state. Keep the exact inspected bytes ourselves so the
    // later send check cannot accidentally rescan stale originals.
    pendingAttachments = pendingAttachments.filter((item) => !names.has(item.filename));
    const timestamp = Date.now();
    for (const item of items) {
      const sanitized = sensitiveFilenames.has(item.filename)
        ? sanitizedByName.get(item.filename)
        : null;
      const content = sanitized?.content_base64 || item.content_base64;
      const encoded = content.slice(content.indexOf(',') + 1);
      const padding = (encoded.match(/=*$/) || [''])[0].length;
      const size = Math.max(0, Math.floor(encoded.length * 3 / 4) - padding);
      pendingAttachments.push({
        ...item,
        content_base64: content,
        mime_type: sanitized?.mime_type || item.mime_type,
        size,
        timestamp,
      });
    }
  }

  function removeComposerAttachment(filename) {
    const stem = filename.replace(/\.[^.]+$/, '').toLowerCase();
    const controls = Array.from(document.querySelectorAll('button, [role="button"]'));
    const removeButton = controls.find((control) => {
      const label = [
        control.getAttribute('aria-label'),
        control.getAttribute('title'),
        control.textContent,
      ].filter(Boolean).join(' ').toLowerCase();
      return label.includes(stem) && /\b(remove|delete|close)\b/.test(label);
    });
    if (removeButton) {
      removeButton.click();
      return true;
    }

    // ChatGPT sometimes labels the remove control generically ("Remove file")
    // and puts the filename on the attachment chip instead of the button.
    const filenameNode = Array.from(document.querySelectorAll('[title], [aria-label], span, p'))
      .find((node) => {
        const label = [node.getAttribute('title'), node.getAttribute('aria-label'), node.textContent]
          .filter(Boolean).join(' ').toLowerCase();
        return label.includes(stem);
      });
    let container = filenameNode;
    for (let depth = 0; container && depth < 6; depth++, container = container.parentElement) {
      const scopedControl = Array.from(container.querySelectorAll?.('button, [role="button"]') || [])
        .find((control) => /\b(remove|delete|close)\b/i.test([
          control.getAttribute('aria-label'), control.getAttribute('title'), control.textContent,
        ].filter(Boolean).join(' ')));
      if (scopedControl) {
        scopedControl.click();
        return true;
      }
    }
    return false;
  }

  function clearHeldBackAttachments(attachments = []) {
    const filenames = new Set([
      ...attachments.map((item) => item?.filename || item?.name).filter(Boolean),
      ...pendingAttachments.map((item) => item.filename).filter(Boolean),
    ]);
    let removedCount = 0;
    for (const filename of filenames) {
      if (removeComposerAttachment(filename)) removedCount++;
    }

    // If the platform exposes a generic remove control with no filename
    // association, clear the remaining queued files by their attachment label.
    let remaining = filenames.size - removedCount;
    if (remaining > 0) {
      const genericRemoveControls = Array.from(document.querySelectorAll('button, [role="button"]'))
        .filter((control) => /\b(remove|delete)\b/i.test([
          control.getAttribute('aria-label'), control.getAttribute('title'), control.textContent,
        ].filter(Boolean).join(' ')) && /\b(file|attachment|upload)\b/i.test([
          control.getAttribute('aria-label'), control.getAttribute('title'), control.textContent,
        ].filter(Boolean).join(' ')));
      for (const control of genericRemoveControls.slice(0, remaining)) control.click();
    }

    // Clear file inputs as well as ChatGPT's visible composer chips. Clearing
    // both prevents the original bytes from remaining queued after dismissal.
    document.querySelectorAll('input[type="file"]').forEach(clearInputFiles);
    clearAttachments();
    isProcessing = false;
  }

  function replaceSensitiveComposerFiles(result, attachments) {
    const mediaMatches = (result.pipeline?.stage_results || result.pipeline?.stages || [])
      .flatMap((stage) => stage.matches || [])
      .filter((match) => (match.source || '').startsWith('media:'));
    if (mediaMatches.length === 0) return true;

    const sensitiveNames = new Set(mediaMatches.map((match) => match.source.slice('media:'.length)));
    const sanitizedByName = new Map((result.sanitized_attachments || []).map((item) => [item.source_filename || item.filename, item]));
    const failedNames = new Set(result.media_redaction_failures || []);
    if ([...failedNames].some((name) => sensitiveNames.has(name))) return false;

    // File uploads are sanitized before they are replayed into ChatGPT. By the
    // time the user confirms the send, ChatGPT may already have consumed and
    // cleared the input element. If the bytes being sent match the inspected
    // sanitized copies, there is nothing left to replace in the DOM.
    const attachmentsByName = new Map((attachments || []).map((item) => [item.filename, item]));
    const alreadySanitized = [...sensitiveNames].every((name) => {
      const attachment = attachmentsByName.get(name);
      const sanitized = sanitizedByName.get(name);
      return !!attachment?.content_base64
        && !!sanitized?.content_base64
        && attachment.content_base64 === sanitized.content_base64;
    });
    if (alreadySanitized) return true;

    const input = document.querySelector('input[type="file"]');
    if (!input) return false;
    const currentFiles = Array.from(input.files || []);
    const attachmentNames = new Set((attachments || []).map((item) => item.filename));
    // The intercepted media must correspond to the selected files that will be
    // replayed. The site may have moved it into a composer chip and cleared the
    // file input; in that case remove the chip before attaching the sanitized
    // replacement so the original cannot remain queued for sending.
    if ([...sensitiveNames].some((name) => !attachmentNames.has(name))) {
      return false;
    }

    try {
      if (currentFiles.length > 0) {
        const replacements = currentFiles.map((file) => {
          if (!sensitiveNames.has(file.name)) return file;
          const sanitized = sanitizedByName.get(file.name);
          if (!sanitized?.content_base64) throw new Error(`Missing sanitized copy for ${file.name}`);
          return fileFromDataUri(sanitized.content_base64, sanitized.filename || file.name, sanitized.mime_type);
        });
        const currentNames = new Set(currentFiles.map((file) => file.name));
        for (const name of sensitiveNames) {
          if (currentNames.has(name)) continue;
          const sanitized = sanitizedByName.get(name);
          if (!sanitized?.content_base64 || !removeComposerAttachment(name)) return false;
          replacements.push(fileFromDataUri(sanitized.content_base64, sanitized.filename || name, sanitized.mime_type));
        }
        if (!replaceInputFiles(input, replacements)) return false;
      } else {
        const sanitizedFiles = [];
        for (const name of sensitiveNames) {
          const sanitized = sanitizedByName.get(name);
          if (!sanitized?.content_base64 || !removeComposerAttachment(name)) return false;
          sanitizedFiles.push(fileFromDataUri(sanitized.content_base64, sanitized.filename || name, sanitized.mime_type));
        }
        if (!replaceInputFiles(input, sanitizedFiles)) return false;
      }
    } catch (err) {
      console.error('[PromptGuard] Could not create sanitized composer files:', err);
      return false;
    }

    rememberInspectedAttachments(attachments || [], sensitiveNames, sanitizedByName);
    return true;
  }

  async function inspectAndReplayFiles(input, fileList) {
    const originals = Array.from(fileList || []);
    if (!input || originals.length === 0) return;

    // The page's file input must not receive the original bytes while inspection
    // is running. Only the sanitized replacements are replayed into the app.
    clearInputFiles(input);
    const serialized = await Promise.all(originals.map(readFileAsBase64));
    if (serialized.some((item) => !item || !item.content_base64)) {
      showOverlayError('PromptGuard could not read every attachment. The files were held back.', [], originals);
      return;
    }

    const result = await inspectPrompt(getPromptText().trim(), serialized);
    if (!result) {
      showOverlayError('PromptGuard could not inspect the attachments. The files were held back.', [], originals);
      return;
    }
    if (result.action === 'BLOCK') {
      showOverlay(result, getPromptText().trim(), serialized);
      return;
    }

    const failedExtractions = (result.pipeline?.media_scan?.extractions || [])
      .filter((item) => !item.success && originals.some((file) => file.name === item.filename));
    if (failedExtractions.length) {
      const details = failedExtractions
        .map((item) => `${item.filename}: ${item.error || 'unsupported or unreadable format'}`)
        .join('; ');
      showOverlayError(`PromptGuard could not scan ${details}. Try a supported format (PDF, DOCX, XLSX, PPTX, ODT, TXT, CSV, JSON, YAML, or an image).`, [], originals);
      return;
    }

    const mediaMatches = (result.pipeline?.stage_results || result.pipeline?.stages || [])
      .flatMap((stage) => stage.matches || [])
      .filter((match) => (match.source || '').startsWith('media:'));
    const sensitiveFilenames = new Set(mediaMatches.map((match) => match.source.slice('media:'.length)));
    const sanitizedByName = new Map((result.sanitized_attachments || []).map((item) => [item.filename, item]));
    const failedNames = new Set(result.media_redaction_failures || []);

    if ([...failedNames].some((name) => originals.some((file) => file.name === name))) {
      showOverlayError('PromptGuard detected sensitive text but could not safely redact that file. It was held back.', [], originals);
      return;
    }

    const replacements = [];
    try {
      for (const file of originals) {
        if (!sensitiveFilenames.has(file.name)) {
          replacements.push(file);
          continue;
        }
        const sanitized = sanitizedByName.get(file.name);
        if (!sanitized?.content_base64) {
          showOverlayError(`PromptGuard could not produce a redacted copy of ${file.name}. The file was held back.`, [], originals);
          return;
        }
        replacements.push(fileFromDataUri(sanitized.content_base64, file.name, sanitized.mime_type));
      }
    } catch (err) {
      showOverlayError('PromptGuard could not prepare the sanitized attachment. The file was held back.', [], originals);
      return;
    }

    if (!replaceInputFiles(input, replacements)) {
      showOverlayError('PromptGuard could not replace the original attachment. The files were held back.', result.sanitized_attachments || [], originals);
      return;
    }
    rememberInspectedAttachments(serialized, sensitiveFilenames, sanitizedByName);
  }

  /* =========================================
     OVERLAY UI
     ========================================= */

  function showOverlay(result, originalPrompt, attachments = []) {
    removeOverlay();

    const action = result.action;
    const iconMap = { ALLOW: '✅', REDACT: '🟡', BLOCK: '🔴' };
    const titleMap = {
      ALLOW: 'Prompt & Media Approved — No Threats Detected',
      REDACT: 'Sensitive Data Detected — Sanitized',
      BLOCK: 'Security Threat Detected — Blocked',
    };
    const classMap = { ALLOW: 'pg-allow', REDACT: 'pg-redact', BLOCK: 'pg-block' };

    overlayEl = document.createElement('div');
    overlayEl.className = 'promptguard-overlay';
    overlayEl.id = 'promptguard-overlay';

    // Format media scanning summary badge & attachment chips if any
    const mediaScan = result.pipeline?.media_scan;
    let mediaBadgeHtml = '';
    const scannedCount = attachments.length || ((mediaScan?.images_scanned || 0) + (mediaScan?.files_scanned || 0));
    if (scannedCount > 0) {
      mediaBadgeHtml = `
        <div class="pg-media-badge">
          <span>📎</span>
          <span>${scannedCount} attachment${scannedCount > 1 ? 's' : ''} scanned (OCR & Document Parsing)</span>
        </div>
      `;
      if (attachments.length > 0) {
        mediaBadgeHtml += `
          <div class="pg-media-list">
            ${attachments.map((a) => `<span class="pg-media-chip">📄 ${escapeHtml(a.filename)} <small style="color:#64748b">(${formatBytes(a.size)})</small></span>`).join('')}
          </div>
        `;
      }
    }

    const reasons = (result.reasons || []).map((r) => {
      let sourceTag = '';
      if (r.toLowerCase().includes('media:') || r.toLowerCase().includes('attachment') || r.toLowerCase().includes('image') || r.toLowerCase().includes('file')) {
        sourceTag = `<span class="pg-source-tag pg-source-media">MEDIA</span>`;
      } else {
        sourceTag = `<span class="pg-source-tag">PROMPT</span>`;
      }
      return `<div class="pg-reason">• ${sourceTag}${escapeHtml(r)}</div>`;
    }).join('');

    let comparisonHtml = '';
    if (action === 'REDACT') {
      comparisonHtml = `
        <div class="pg-comparison">
          <div class="pg-compare-col">
            <div class="pg-compare-label">Original Prompt</div>
            <div class="pg-compare-text pg-original">${escapeHtml(originalPrompt || '(No text prompt, media attached)')}</div>
          </div>
          <div class="pg-compare-col">
            <div class="pg-compare-label">Sanitized Prompt</div>
            <div class="pg-compare-text pg-sanitized">${escapeHtml(result.redacted_prompt || '(Empty)')}</div>
          </div>
        </div>
      `;
    }

    let actionsHtml = '';
    if (action === 'ALLOW') {
      actionsHtml = `<button class="pg-btn pg-btn-proceed" id="pg-proceed-btn">Proceed →</button>`;
    } else if (action === 'REDACT') {
      actionsHtml = `
        <button class="pg-btn pg-btn-proceed" id="pg-proceed-redacted-btn">Send Sanitized Version →</button>
        <button class="pg-btn pg-btn-cancel" id="pg-cancel-btn">Cancel</button>
      `;
    } else {
      actionsHtml = `<button class="pg-btn pg-btn-cancel" id="pg-cancel-btn">Dismiss</button>`;
    }

    overlayEl.innerHTML = `
      <div class="pg-overlay-backdrop" id="pg-backdrop"></div>
      <div class="pg-overlay-card ${classMap[action]}">
        <div class="pg-overlay-header">
          <div class="pg-overlay-icon">${iconMap[action]}</div>
          <div>
            <div class="pg-overlay-title">${titleMap[action]}</div>
            <div class="pg-overlay-badge ${classMap[action]}">${action}</div>
          </div>
          <button class="pg-close-btn" id="pg-close-btn">✕</button>
        </div>
        <div class="pg-overlay-body">
          ${mediaBadgeHtml}
          ${reasons}
          ${comparisonHtml}
        </div>
        <div class="pg-overlay-footer">
          ${actionsHtml}
        </div>
      </div>
    `;

    document.body.appendChild(overlayEl);

    // Bind actions
    const closeBtn = document.getElementById('pg-close-btn');
    const backdrop = document.getElementById('pg-backdrop');
    const proceedBtn = document.getElementById('pg-proceed-btn');
    const proceedRedactedBtn = document.getElementById('pg-proceed-redacted-btn');
    const cancelBtn = document.getElementById('pg-cancel-btn');

    if (closeBtn) closeBtn.addEventListener('click', removeOverlay);
    if (backdrop) backdrop.addEventListener('click', removeOverlay);
    if (cancelBtn) cancelBtn.addEventListener('click', () => {
      clearPromptInput();
      clearAttachments();
      removeOverlay();
    });

    if (proceedBtn) {
      proceedBtn.addEventListener('click', () => {
        removeOverlay();
        // Re-set original text and click send
        if (originalPrompt) {
          setPromptText(originalPrompt);
        }
        setTimeout(() => {
          clickSendButtonDirect();
          clearAttachments();
        }, 300);
      });
    }

    if (proceedRedactedBtn) {
      proceedRedactedBtn.addEventListener('click', () => {
        if (!replaceSensitiveComposerFiles(result, attachments)) {
          showOverlayError('ChatGPT had already taken control of the attachment, so PromptGuard could not swap it in place. The original was held back. Download a sanitized copy if one is available, then attach it to continue.', result.sanitized_attachments || [], attachments);
          return;
        }
        removeOverlay();
        // Replace with redacted text and send
        setPromptText(result.redacted_prompt);
        setTimeout(() => {
          clickSendButtonDirect();
          clearAttachments();
        }, 300);
      });
    }
  }

  function removeOverlay() {
    const el = document.getElementById('promptguard-overlay');
    if (el) {
      el.classList.add('pg-fade-out');
      setTimeout(() => el.remove(), 200);
    }
    overlayEl = null;
  }

  /**
   * Clicks the send button directly, bypassing our interceptor.
   * We temporarily set a flag so our listener doesn't re-intercept.
   */
  function clickSendButtonDirect() {
    bypassInterception = true;
    const site = detectSite();

    if (site === 'claude' && window.__promptguard_claude) {
      window.__promptguard_claude.clickSend();
    } else {
      const sendBtn = getSendButton();
      if (sendBtn) {
        sendBtn.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
        sendBtn.dispatchEvent(new MouseEvent('mouseup', { bubbles: true }));
        sendBtn.click();
      }
      // Also try pressing Enter on the input for sites using textarea
      if (['chatgpt', 'gemini', 'mistral', 'groq', 'cohere'].includes(site)) {
        const textarea = document.querySelector('textarea')
          || document.getElementById('prompt-textarea');
        if (textarea) {
          textarea.dispatchEvent(new KeyboardEvent('keydown', {
            key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true
          }));
        }
      }
    }

    setTimeout(() => { bypassInterception = false; }, 800);
  }

  /* =========================================
     INTERCEPTION LOGIC
     ========================================= */

  /**
   * Scan the composer/chat area for visible image previews (base64 or blob URLs).
   * This is a fallback for when paste/drop events weren't captured in time.
   */
  async function captureComposerImages() {
    const captured = [];
    // Selectors for image preview containers used by ChatGPT, Claude, Gemini, etc.
    const previewImgSelectors = [
      'form img[src^="data:"]',
      'form img[src^="blob:"]',
      '#thread-form img[src^="data:"]',
      '#thread-form img[src^="blob:"]',
      '[class*="composer"] img[src^="data:"]',
      '[class*="composer"] img[src^="blob:"]',
      '[class*="attachment"] img[src^="data:"]',
      '[class*="attachment"] img[src^="blob:"]',
      '[class*="upload"] img[src^="data:"]',
      '[class*="upload"] img[src^="blob:"]',
      '[class*="preview"] img[src^="data:"]',
      '[class*="preview"] img[src^="blob:"]',
      '[data-testid*="attachment"] img',
      '[data-testid*="upload"] img',
    ];

    const seen = new Set(pendingAttachments.map((a) => a.content_base64.slice(0, 80)));

    for (const sel of previewImgSelectors) {
      const imgs = document.querySelectorAll(sel);
      for (const img of imgs) {
        const src = img.src || img.getAttribute('src') || '';
        if (!src) continue;
        const key = src.slice(0, 80);
        if (seen.has(key)) continue;
        seen.add(key);

        if (src.startsWith('data:')) {
          // Inline base64 image — use directly
          const mimeMatch = src.match(/^data:([^;]+);/);
          const mime = mimeMatch ? mimeMatch[1] : 'image/png';
          const ext = mime.split('/')[1] || 'png';
          captured.push({
            filename: `preview_image.${ext}`,
            content_base64: src,
            mime_type: mime,
            size: src.length,
            timestamp: Date.now(),
          });
          console.log(`[PromptGuard] Captured inline preview image (data URI, ${mime})`);
        } else if (src.startsWith('blob:')) {
          // Blob URL — fetch and convert to base64
          try {
            const resp = await fetch(src);
            const blob = await resp.blob();
            const mime = blob.type || 'image/png';
            const ext = mime.split('/')[1] || 'png';
            const b64 = await new Promise((res) => {
              const reader = new FileReader();
              reader.onload = () => res(reader.result);
              reader.readAsDataURL(blob);
            });
            captured.push({
              filename: `preview_image.${ext}`,
              content_base64: b64,
              mime_type: mime,
              size: blob.size,
              timestamp: Date.now(),
            });
            console.log(`[PromptGuard] Captured blob preview image (${mime}, ${formatBytes(blob.size)})`);
          } catch (err) {
            console.warn('[PromptGuard] Failed to fetch blob image:', err);
          }
        }
      }
    }
    return captured;
  }

  /**
   * IMPORTANT: e.preventDefault() MUST be called synchronously before the first
   * await. This function assumes the caller has already called:
   *   e.preventDefault() / e.stopPropagation() / e.stopImmediatePropagation()
   *   isProcessing = true
   * …synchronously, before calling this async function.
   *
   * If there is nothing to scan after awaiting FileReader/DOM, we release by
   * calling clickSendButtonDirect() so the user's message still goes through.
   */
  async function handleInterception(capturedPromptText) {
    // Wait for any in-progress FileReader reads (e.g. user pasted an image
    // a moment before clicking Send).
    if (pendingReadPromises.length > 0) {
      try { await Promise.allSettled(pendingReadPromises); } catch (_) {}
    }

    // Re-read prompt text here too (may have changed while we awaited)
    const promptText = capturedPromptText || getPromptText().trim();
    let attachments = getActiveAttachments();

    // Fallback: scan the DOM for image previews in the composer area
    // (covers cases where paste event wasn't captured or FileReader was too slow)
    if (attachments.length === 0) {
      const domImages = await captureComposerImages();
      if (domImages.length > 0) {
        pendingAttachments.push(...domImages);
        attachments = getActiveAttachments();
      }
    }

    // If there is truly nothing to scan, release and let the original send go
    if (!promptText && attachments.length === 0) {
      isProcessing = false;
      clickSendButtonDirect();
      return;
    }

    // Show analyzing state
    showAnalyzingOverlay(attachments.length);

    // Inspect via gateway
    const result = await inspectPrompt(promptText, attachments);

    if (!result) {
      // Gateway offline — show warning but allow through
      removeOverlay();
      showOverlayError('Could not connect to PromptGuard gateway (localhost:8000). Prompt was not inspected.', [], attachments);
      isProcessing = false;
      return;
    }

    // Show result overlay
    showOverlay(result, promptText, attachments);
    isProcessing = false;
  }

  function showAnalyzingOverlay(attachmentCount = 0) {
    removeOverlay();

    overlayEl = document.createElement('div');
    overlayEl.className = 'promptguard-overlay';
    overlayEl.id = 'promptguard-overlay';

    const mediaSubtext = attachmentCount > 0
      ? `Analyzing prompt & ${attachmentCount} attachment${attachmentCount > 1 ? 's' : ''} (OCR + Docs)`
      : `Running 4-stage security pipeline`;

    overlayEl.innerHTML = `
      <div class="pg-overlay-backdrop"></div>
      <div class="pg-overlay-card pg-analyzing">
        <div class="pg-overlay-header">
          <div class="pg-overlay-icon">🛡️</div>
          <div>
            <div class="pg-overlay-title">Analyzing Content...</div>
            <div class="pg-overlay-subtitle">${escapeHtml(mediaSubtext)}</div>
          </div>
        </div>
        <div class="pg-overlay-body" style="text-align: center; padding: 24px;">
          <div class="pg-spinner"></div>
          <div style="margin-top: 12px; color: #9ba3b5; font-size: 12px;">
            PII · Credentials · Financial · OCR & Documents · Intent AI
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(overlayEl);
  }

  function downloadSanitizedAttachment(attachment) {
    try {
      const dataUri = attachment?.content_base64 || '';
      const comma = dataUri.indexOf(',');
      if (comma < 0) throw new Error('Missing sanitized file data');
      const metadata = dataUri.slice(0, comma);
      const mime = (metadata.match(/^data:([^;]+)/) || [])[1]
        || attachment.mime_type || 'application/octet-stream';
      const binary = atob(dataUri.slice(comma + 1));
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
      const link = document.createElement('a');
      link.href = url;
      const originalName = attachment.filename || 'attachment';
      const dot = originalName.lastIndexOf('.');
      link.download = dot > 0
        ? `${originalName.slice(0, dot)}_sanitized${originalName.slice(dot)}`
        : `${originalName}_sanitized`;
      link.style.display = 'none';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30_000);
      return true;
    } catch (err) {
      console.error('[PromptGuard] Could not download sanitized attachment:', err);
      return false;
    }
  }

  function downloadSanitizedAttachmentAndClose(attachment, heldAttachments = []) {
    if (!downloadSanitizedAttachment(attachment)) return false;
    // A successful download is the recovery action for this blocking state.
    // Remove the held original and close the overlay so the user can attach
    // the downloaded copy in ChatGPT without refreshing the page.
    clearHeldBackAttachments(heldAttachments);
    removeOverlay();
    return true;
  }

  function showOverlayError(message, sanitizedAttachments = [], attachmentsToClear = []) {
    isProcessing = false;
    removeOverlay();

    const downloadableAttachments = sanitizedAttachments
      .filter((item) => item?.content_base64)
    const downloadButtons = downloadableAttachments
      .map((item, index) => `<button class="pg-btn pg-btn-proceed" data-pg-download="${index}">Download sanitized ${escapeHtml(item.filename || 'file')}</button>`)
      .join('');
    const noDownloadNote = message.includes('sanitized copy') && downloadableAttachments.length === 0
      ? '<div class="pg-reason">No sanitized copy could be generated, so there is no file to download. The original remains held back.</div>'
      : '';

    overlayEl = document.createElement('div');
    overlayEl.className = 'promptguard-overlay';
    overlayEl.id = 'promptguard-overlay';

    overlayEl.innerHTML = `
      <div class="pg-overlay-backdrop" id="pg-backdrop"></div>
      <div class="pg-overlay-card pg-block">
        <div class="pg-overlay-header">
          <div class="pg-overlay-icon">⚠️</div>
          <div>
            <div class="pg-overlay-title">PromptGuard Held Back the File</div>
          </div>
          <button class="pg-close-btn" id="pg-close-btn">✕</button>
        </div>
        <div class="pg-overlay-body">
          <div class="pg-reason">${escapeHtml(message)}</div>
          ${noDownloadNote}
        </div>
        <div class="pg-overlay-footer">
          ${downloadButtons}
          <button class="pg-btn pg-btn-cancel" id="pg-cancel-btn">Dismiss</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlayEl);

    const dismissAndClear = () => {
      clearHeldBackAttachments(attachmentsToClear);
      removeOverlay();
    };
    overlayEl.__promptGuardErrorActions = {
      dismiss: dismissAndClear,
      download: (index) => downloadSanitizedAttachmentAndClose(downloadableAttachments[index], attachmentsToClear),
    };
  }

  /* =========================================
     EVENT LISTENERS SETUP
     ========================================= */

  function attachListeners() {
    if (listenersAttached) return;
    listenersAttached = true;

    const site = detectSite();
    console.log(`[PromptGuard] Attaching event listeners for ${site}`);

    // Route dropped files through the same pre-upload inspection path.
    document.addEventListener('drop', (e) => {
      if (!e.dataTransfer?.files?.length) return;
      if (!isEnabled) return;
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      const input = e.target?.closest?.('form')?.querySelector('input[type="file"]')
        || document.querySelector('input[type="file"]');
      if (!input) {
        showOverlayError('PromptGuard could not route the dropped file for inspection. It was held back.', [], Array.from(e.dataTransfer.files));
        return;
      }
      void inspectAndReplayFiles(input, e.dataTransfer.files);
    }, true);

    // Route pasted files through inspection before the site's paste handler.
    document.addEventListener('paste', (e) => {
      if (e.clipboardData) {
        const files = [];
        if (e.clipboardData.files && e.clipboardData.files.length > 0) {
          for (let i = 0; i < e.clipboardData.files.length; i++) {
            files.push(e.clipboardData.files[i]);
          }
        } else if (e.clipboardData.items) {
          for (let i = 0; i < e.clipboardData.items.length; i++) {
            const item = e.clipboardData.items[i];
            if (item.kind === 'file') {
              const file = item.getAsFile();
              if (file) {
                // Give clipboard images a proper filename+extension if missing
                if (!file.name && file.type) {
                  const ext = file.type.split('/')[1] || 'png';
                  // Wrap in a new File with a proper name
                  const namedFile = new File([file], `clipboard_image.${ext}`, { type: file.type });
                  files.push(namedFile);
                } else {
                  files.push(file);
                }
              }
            }
          }
        }
        if (files.length > 0) {
          if (!isEnabled) return;
          console.log(`[PromptGuard] Paste captured ${files.length} file(s) from clipboard`);
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          const input = e.target?.closest?.('form')?.querySelector('input[type="file"]')
            || document.querySelector('input[type="file"]');
          if (!input) {
            showOverlayError('PromptGuard could not route the pasted file for inspection. It was held back.', [], files);
            return;
          }
          void inspectAndReplayFiles(input, files);
        }
      }
    }, true);

    // ── Event blocker: kill ALL send-related events while processing ──
    // This is critical because mousedown sets isProcessing=true, but the
    // browser still fires mouseup, pointerup, and click as separate events.
    // Without blocking them too, they propagate to React/the LLM framework.
    function blockWhileProcessing(e) {
      if (isProcessing && !bypassInterception) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        return true;
      }
      return false;
    }

    // Handler for send button clicks / touches / form submits.
    // CRITICAL: e.preventDefault() + isProcessing must be set SYNCHRONOUSLY here,
    // before calling the async handleInterception. Once we yield with await,
    // the browser has already processed the event and preventDefault() has no effect.
    function handleSendTrigger(e) {
      if (!isEnabled || bypassInterception) return;

      // While processing, block ALL send-related events so they don't leak to React
      if (blockWhileProcessing(e)) return;

      const sendBtn = getSendButton();
      const isSendClick = sendBtn && (e.target === sendBtn || sendBtn.contains(e.target));
      const isFormSubmit = e.type === 'submit';

      if (isSendClick || isFormSubmit) {
        const promptText = getPromptText().trim();
        // Intercept if there is text, existing attachments, OR pending FileReader reads
        const hasContent = promptText || pendingAttachments.length > 0 || pendingReadPromises.length > 0;
        if (hasContent) {
          // ── SYNCHRONOUS prevention — must happen before any await ──
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          isProcessing = true;
          // ── Async inspection (e is already cancelled above) ──
          handleInterception(promptText);
        }
      }
    }

    // Register on ALL event types that could trigger a send, including
    // mouseup/pointerup which fire AFTER mousedown and could leak.
    document.addEventListener('mousedown', handleSendTrigger, true);
    document.addEventListener('mouseup', handleSendTrigger, true);
    document.addEventListener('pointerdown', handleSendTrigger, true);
    document.addEventListener('pointerup', handleSendTrigger, true);
    document.addEventListener('click', handleSendTrigger, true);
    document.addEventListener('submit', handleSendTrigger, true);

    // Intercept Enter key in input.
    // Same principle: e.preventDefault() must fire synchronously before any await.
    document.addEventListener('keydown', (e) => {
      if (!isEnabled || bypassInterception) return;
      // Block keydown while processing (prevents repeat Enter presses)
      if (blockWhileProcessing(e)) return;
      if (e.key !== 'Enter' || e.shiftKey) return;

      const currentSite = detectSite();
      let isInPromptInput = false;

      if (currentSite === 'chatgpt') {
        const inputSelectors = [
          '#prompt-textarea',
          '[contenteditable="true"]',
          'textarea',
          '[role="textbox"]',
          'form',
        ];
        isInPromptInput = inputSelectors.some((sel) => {
          const els = document.querySelectorAll(sel);
          return Array.from(els).some((el) => el === e.target || el.contains(e.target));
        });
        if (!isInPromptInput && e.target && e.target.closest) {
          isInPromptInput = !!(
            e.target.closest('#prompt-textarea') ||
            e.target.closest('form') ||
            e.target.closest('[contenteditable="true"]') ||
            e.target.closest('textarea')
          );
        }
      }

      if (currentSite === 'claude') {
        const editor = window.__promptguard_claude
          ? window.__promptguard_claude.getEditor()
          : document.querySelector('.ProseMirror[contenteditable="true"]')
            || document.querySelector('[contenteditable="true"]');
        if (editor) {
          isInPromptInput = editor.contains(e.target) || e.target === editor;
        }
      }

      if (currentSite === 'gemini') {
        const editor = document.querySelector('.ql-editor[contenteditable="true"]')
          || document.querySelector('rich-textarea [contenteditable="true"]')
          || document.querySelector('[contenteditable="true"]');
        if (editor) {
          isInPromptInput = editor.contains(e.target) || e.target === editor;
        }
      }

      if (['mistral', 'groq', 'cohere'].includes(currentSite)) {
        const textarea = document.querySelector('textarea');
        const editable = document.querySelector('[contenteditable="true"][role="textbox"]')
          || document.querySelector('[contenteditable="true"]');
        isInPromptInput = (textarea && textarea.contains(e.target))
          || (editable && (editable.contains(e.target) || e.target === editable));
      }

      if (isInPromptInput) {
        const promptText = getPromptText().trim();
        const hasContent = promptText || pendingAttachments.length > 0 || pendingReadPromises.length > 0;
        if (hasContent) {
          // ── SYNCHRONOUS prevention ──
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          isProcessing = true;
          // ── Async inspection ──
          handleInterception(promptText);
        }
      }
    }, true);
  }


  /* =========================================
     MUTATION OBSERVER — Wait for editor UI
     ========================================= */

  function waitForEditorAndAttach() {
    const site = detectSite();
    if (site === 'unknown') return;

    const checkEditor = () => {
      if (site === 'claude' && window.__promptguard_claude) {
        return !!window.__promptguard_claude.getEditor();
      }
      return !!(
        document.getElementById('prompt-textarea') ||
        document.querySelector('textarea') ||
        document.querySelector('[contenteditable="true"]')
      );
    };

    if (checkEditor()) {
      console.log(`[PromptGuard] ${site} editor found immediately`);
      attachListeners();
      return;
    }

    console.log(`[PromptGuard] Waiting for ${site} editor to appear...`);
    const observer = new MutationObserver(() => {
      if (checkEditor()) {
        console.log(`[PromptGuard] ${site} editor detected via MutationObserver`);
        observer.disconnect();
        attachListeners();
      }
    });

    // At document_start the body may not exist yet. Observe the document root
    // so lazy editor detection works on the first initialization as well.
    const observationRoot = document.body || document.documentElement;
    if (!observationRoot) {
      observer.disconnect();
      return;
    }
    observer.observe(observationRoot, {
      childList: true,
      subtree: true,
    });

    // Safety timeout: stop observing after 30 seconds
    setTimeout(() => {
      observer.disconnect();
      if (!listenersAttached) {
        console.warn(`[PromptGuard] Timed out waiting for ${site} editor, attaching listeners anyway`);
        attachListeners();
      }
    }, 30000);
  }

  /* =========================================
     UTILITIES
     ========================================= */

  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text || '';
    return div.innerHTML;
  }

  /* =========================================
     INJECT CSS (for MAIN world where CSS may
     not be injected via manifest)
     ========================================= */

  function injectStyles() {
    // Check if styles are already present
    if (document.getElementById('promptguard-injected-styles')) return;

    const style = document.createElement('style');
    style.id = 'promptguard-injected-styles';
    style.textContent = `
      .promptguard-overlay {
        position: fixed;
        top: 0; left: 0; right: 0; bottom: 0;
        z-index: 2147483647;
        display: flex;
        align-items: center;
        justify-content: center;
        animation: pgFadeIn 0.2s ease;
      }
      .promptguard-overlay.pg-fade-out {
        animation: pgFadeOut 0.2s ease forwards;
      }
      .pg-overlay-backdrop {
        position: absolute;
        inset: 0;
        background: rgba(0, 0, 0, 0.55);
        backdrop-filter: blur(4px);
      }
      .pg-overlay-card {
        position: relative;
        width: 520px;
        max-width: 90vw;
        max-height: 80vh;
        overflow-y: auto;
        background: #1a1a2e;
        border: 1px solid rgba(255,255,255,0.08);
        border-radius: 16px;
        box-shadow: 0 24px 80px rgba(0,0,0,0.5);
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        color: #e8eaf0;
      }
      .pg-overlay-card.pg-allow { border-color: rgba(52, 211, 153, 0.3); }
      .pg-overlay-card.pg-redact { border-color: rgba(251, 191, 36, 0.3); }
      .pg-overlay-card.pg-block { border-color: rgba(248, 113, 113, 0.3); }
      .pg-overlay-card.pg-analyzing { border-color: rgba(99, 102, 241, 0.3); }
      .pg-overlay-header {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 18px 20px 14px;
        border-bottom: 1px solid rgba(255,255,255,0.06);
      }
      .pg-overlay-icon { font-size: 28px; flex-shrink: 0; }
      .pg-overlay-title {
        font-size: 15px;
        font-weight: 700;
        letter-spacing: -0.3px;
      }
      .pg-overlay-subtitle {
        font-size: 12px;
        color: #6b7280;
        margin-top: 2px;
      }
      .pg-overlay-badge {
        display: inline-block;
        font-size: 10px;
        font-weight: 700;
        padding: 2px 8px;
        border-radius: 6px;
        margin-top: 4px;
        letter-spacing: 0.5px;
      }
      .pg-overlay-badge.pg-allow { background: rgba(52,211,153,0.15); color: #34d399; }
      .pg-overlay-badge.pg-redact { background: rgba(251,191,36,0.15); color: #fbbf24; }
      .pg-overlay-badge.pg-block { background: rgba(248,113,113,0.15); color: #f87171; }
      .pg-close-btn {
        position: absolute;
        top: 14px; right: 14px;
        background: none; border: none;
        color: #6b7280; font-size: 16px;
        cursor: pointer;
        padding: 4px 8px;
        border-radius: 6px;
        transition: all 0.15s;
      }
      .pg-close-btn:hover { background: rgba(255,255,255,0.06); color: #e8eaf0; }
      .pg-overlay-body { padding: 16px 20px; }
      .pg-reason {
        font-size: 13px;
        color: #9ba3b5;
        padding: 6px 0;
        line-height: 1.5;
      }
      .pg-comparison {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 12px;
        margin-top: 12px;
      }
      .pg-compare-label {
        font-size: 11px;
        font-weight: 600;
        color: #6b7280;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: 6px;
      }
      .pg-compare-text {
        font-size: 12px;
        line-height: 1.6;
        padding: 10px 12px;
        border-radius: 8px;
        word-break: break-word;
      }
      .pg-compare-text.pg-original {
        background: rgba(248,113,113,0.08);
        border: 1px solid rgba(248,113,113,0.15);
        color: #fca5a5;
      }
      .pg-compare-text.pg-sanitized {
        background: rgba(52,211,153,0.08);
        border: 1px solid rgba(52,211,153,0.15);
        color: #6ee7b7;
      }
      .pg-overlay-footer {
        display: flex;
        gap: 10px;
        padding: 14px 20px 18px;
        border-top: 1px solid rgba(255,255,255,0.06);
      }
      .pg-btn {
        flex: 1;
        padding: 10px 16px;
        border: none;
        border-radius: 10px;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.15s;
        font-family: inherit;
      }
      .pg-btn-proceed {
        background: linear-gradient(135deg, #6366f1, #8b5cf6);
        color: white;
      }
      .pg-btn-proceed:hover {
        box-shadow: 0 4px 20px rgba(99,102,241,0.3);
        transform: translateY(-1px);
      }
      .pg-btn-cancel {
        background: rgba(255,255,255,0.06);
        color: #9ba3b5;
      }
      .pg-btn-cancel:hover {
        background: rgba(255,255,255,0.1);
        color: #e8eaf0;
      }
      .pg-spinner {
        width: 32px; height: 32px;
        border: 3px solid rgba(99,102,241,0.2);
        border-top-color: #6366f1;
        border-radius: 50%;
        animation: pgSpin 0.8s linear infinite;
        margin: 0 auto;
      }
      .pg-media-badge {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        background: rgba(99, 102, 241, 0.12);
        border: 1px solid rgba(99, 102, 241, 0.25);
        color: #a5b4fc;
        font-size: 11.5px;
        font-weight: 600;
        padding: 4px 10px;
        border-radius: 6px;
        margin-bottom: 10px;
      }
      .pg-media-list {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin-top: 6px;
        margin-bottom: 10px;
      }
      .pg-media-chip {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 6px;
        padding: 3px 8px;
        font-size: 11px;
        color: #cbd5e1;
      }
      .pg-source-tag {
        display: inline-block;
        font-size: 10px;
        font-weight: 700;
        padding: 1px 6px;
        border-radius: 4px;
        background: rgba(99, 102, 241, 0.15);
        color: #a5b4fc;
        border: 1px solid rgba(99, 102, 241, 0.3);
        margin-right: 5px;
        vertical-align: middle;
      }
      .pg-source-tag.pg-source-media {
        background: rgba(236, 72, 153, 0.15);
        color: #f472b6;
        border-color: rgba(236, 72, 153, 0.3);
      }
      @keyframes pgSpin { to { transform: rotate(360deg); } }
      @keyframes pgFadeIn { from { opacity: 0; } to { opacity: 1; } }
      @keyframes pgFadeOut { from { opacity: 1; } to { opacity: 0; } }
    `;
    document.head.appendChild(style);
  }

  /* =========================================
     INITIALIZATION
     ========================================= */

  function init() {
    const site = detectSite();
    if (site === 'unknown') return;

    console.log(`[PromptGuard] Content script initialized on ${site}`);

    // Inject styles (if head/body is present)
    if (document.head || document.documentElement) {
      try { injectStyles(); } catch (e) {}
    }

    // waitForEditorAndAttach handles both the immediate case (editor already
    // in DOM) and the lazy-load case (editor appears after navigation).
    // Do NOT call attachListeners() directly here — waitForEditorAndAttach()
    // calls it at the right time, and calling it twice causes redundant
    // MutationObserver registrations.
    waitForEditorAndAttach();
  }

  // Attach immediately if document object exists
  if (typeof document !== 'undefined') {
    init();
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  }
})();
