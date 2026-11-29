// Safe DOM builder: text is always set via textContent, never parsed as HTML.
const ALLOWED_ATTRS = new Set(['type', 'placeholder', 'value', 'name', 'id', 'for', 'href', 'rel',
  'target', 'download', 'src', 'alt', 'autocomplete', 'spellcheck', 'rows', 'maxlength', 'minlength',
  'accept', 'multiple', 'disabled', 'required', 'title', 'aria-label', 'role', 'tabindex',
  'data-text', 'data-id', 'list', 'readonly', 'autocapitalize', 'inputmode', 'hidden', 'selected']);

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked') el.checked = !!v;
      else if (ALLOWED_ATTRS.has(k)) {
        if ((k === 'href' || k === 'src') && !isSafeUrl(String(v))) continue;
        el.setAttribute(k, v === true ? '' : String(v));
      } else throw new Error(`attr not allowed: ${k}`);
    }
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function isSafeUrl(u) {
  if (u.startsWith('#') || u.startsWith('blob:')) return true;
  try {
    const p = new URL(u, location.href);
    return p.protocol === 'https:' || p.protocol === 'http:';
  } catch { return false; }
}

export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
