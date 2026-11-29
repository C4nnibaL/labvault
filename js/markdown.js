// Tiny, safe Markdown subset -> DOM nodes (no innerHTML anywhere).
// Supports: # headings, ``` fenced code ```, `inline code`, **bold**, *italic*,
// - / * / 1. lists, > quotes, --- rules, [text](https://url), paragraphs.
import { h, isSafeUrl } from './dom.js';

const INLINE = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\*[^*\s][^*]*\*)|(\[[^\]]+\]\([^)\s]+\))/;

function inline(text) {
  const out = [];
  let rest = text;
  while (rest.length) {
    const m = INLINE.exec(rest);
    if (!m) { out.push(rest); break; }
    if (m.index > 0) out.push(rest.slice(0, m.index));
    const tok = m[0];
    if (m[1]) out.push(h('code', { class: 'ic', text: tok.slice(1, -1) }));
    else if (m[2]) out.push(h('strong', null, inline(tok.slice(2, -2))));
    else if (m[3]) out.push(h('em', null, inline(tok.slice(1, -1))));
    else if (m[4]) {
      const lm = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(tok);
      const url = lm[2];
      if (/^https?:\/\//i.test(url) && isSafeUrl(url)) {
        out.push(h('a', { href: url, rel: 'noopener noreferrer', target: '_blank' }, lm[1]));
      } else out.push(tok);
    }
    rest = rest.slice(m.index + tok.length);
  }
  return out;
}

export function renderMarkdown(src) {
  const root = h('div', { class: 'md' });
  const lines = String(src || '').replace(/\r\n?/g, '\n').split('\n');
  let i = 0, para = [];
  const flush = () => { if (para.length) { root.append(h('p', null, inline(para.join(' ')))); para = []; } };

  while (i < lines.length) {
    const line = lines[i];
    const fence = /^```\s*([\w+-]*)\s*$/.exec(line);
    if (fence) {
      flush();
      const buf = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) buf.push(lines[i++]);
      i++;
      const pre = h('pre', { class: 'code' }, h('code', { text: buf.join('\n') }));
      if (fence[1]) pre.append(h('span', { class: 'lang', text: fence[1] }));
      root.append(pre);
      continue;
    }
    const hd = /^(#{1,6})\s+(.*)$/.exec(line);
    if (hd) { flush(); root.append(h('h' + Math.min(hd[1].length + 2, 6), null, inline(hd[2]))); i++; continue; }
    if (/^\s*(-{3,}|\*{3,})\s*$/.test(line)) { flush(); root.append(h('hr')); i++; continue; }
    if (/^>\s?/.test(line)) {
      flush();
      const buf = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) buf.push(lines[i++].replace(/^>\s?/, ''));
      root.append(h('blockquote', null, inline(buf.join(' '))));
      continue;
    }
    const li = /^\s*([-*]|\d+\.)\s+(.*)$/.exec(line);
    if (li) {
      flush();
      const ordered = /\d/.test(li[1]);
      const list = h(ordered ? 'ol' : 'ul');
      while (i < lines.length) {
        const m = /^\s*([-*]|\d+\.)\s+(.*)$/.exec(lines[i]);
        if (!m) break;
        list.append(h('li', null, inline(m[2])));
        i++;
      }
      root.append(list);
      continue;
    }
    if (!line.trim()) { flush(); i++; continue; }
    para.push(line.trim());
    i++;
  }
  flush();
  return root;
}
