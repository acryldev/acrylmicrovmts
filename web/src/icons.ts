/** Inline stroke icons, sized by CSS. No external assets. */

const paths: Record<string, string> = {
  vault:
    '<rect x="4" y="3" width="16" height="18" rx="3"/><circle cx="12" cy="11" r="3.2"/><path d="M12 14.2V17"/><path d="M7 7h2"/>',
  items: '<rect x="4" y="4" width="6" height="6" rx="1.5"/><rect x="14" y="4" width="6" height="6" rx="1.5"/><rect x="4" y="14" width="6" height="6" rx="1.5"/><rect x="14" y="14" width="6" height="6" rx="1.5"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8-8"/><path d="M16 7l2 2"/><path d="M14 9l2 2"/>',
  user: '<circle cx="12" cy="7.5" r="4"/><path d="M4.5 20c.8-3.7 3.7-5.5 7.5-5.5s6.7 1.8 7.5 5.5"/>',
  agents:
    '<rect x="4" y="7" width="16" height="12" rx="3"/><path d="M9 12v2"/><path d="M15 12v2"/><path d="M12 4v3"/><path d="M2 12v2"/><path d="M22 12v2"/>',
  activity: '<path d="M3 12h4l2.5-7 5 14L17 12h4"/>',
  settings:
    '<circle cx="12" cy="12" r="3"/><path d="M12 2.8v2.4M12 18.8v2.4M4.6 7.2l2 1.2M17.4 15.6l2 1.2M4.6 16.8l2-1.2M17.4 8.4l2-1.2"/><circle cx="12" cy="12" r="6.2"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.2 4.2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="9" y="9" width="10" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  eye: '<path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z"/><circle cx="12" cy="12" r="2.7"/>',
  "eye-off":
    '<path d="M3 3l18 18"/><path d="M10.6 6.2A10 10 0 0 1 12 6c6 0 9.5 6 9.5 6a17 17 0 0 1-3 3.6"/><path d="M6.3 7.7C4 9.3 2.5 12 2.5 12s3.5 6 9.5 6a9.7 9.7 0 0 0 3.7-.7"/><path d="M9.8 9.9a3 3 0 0 0 4.3 4.2"/>',
  trash: '<path d="M4 7h16"/><path d="M9 7V4.5h6V7"/><path d="M6.5 7l1 12.5h9l1-12.5"/><path d="M10 11v5M14 11v5"/>',
  edit: '<path d="M4 20l4.2-1L19 8.2 15.8 5 5 15.8z"/><path d="M13.5 7.3l3.2 3.2"/>',
  folder: '<path d="M3.5 6.5A2 2 0 0 1 5.5 4.5H10l2 2h6.5a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
  "folder-plus":
    '<path d="M3.5 6.5A2 2 0 0 1 5.5 4.5H10l2 2h6.5a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/><path d="M12 11v6M9 14h6"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2.5M12 19.5V22M4.2 4.2l1.8 1.8M18 18l1.8 1.8M2 12h2.5M19.5 12H22M4.2 19.8L6 18M18 6l1.8-1.8"/>',
  moon: '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z"/>',
  logout: '<path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4"/><path d="M14 8l4 4-4 4"/><path d="M18 12H9"/>',
  shield: '<path d="M12 3l7 3v5c0 4.6-3 8.2-7 10-4-1.8-7-5.4-7-10V6z"/><path d="M8.8 12l2.2 2.2 4.2-4.4"/>',
  alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v4"/><path d="M12 17h.01"/>',
  link: '<path d="M10 13a4.5 4.5 0 0 0 6.4.2l2.4-2.4a4.5 4.5 0 0 0-6.4-6.4L11 5.8"/><path d="M14 11a4.5 4.5 0 0 0-6.4-.2L5.2 13.2a4.5 4.5 0 0 0 6.4 6.4L13 18.2"/>',
  download: '<path d="M12 4v11"/><path d="M7.5 11l4.5 4.5L16.5 11"/><path d="M5 20h14"/>',
  up: '<path d="M12 20V9"/><path d="M7.5 13L12 8.5l4.5 4.5"/><path d="M5 4h14"/>',
  lock: '<rect x="5" y="10" width="14" height="10" rx="2.5"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10"/><circle cx="12" cy="15" r="1.2"/>',
  arrow: '<path d="M5 12h14"/><path d="M13 6l6 6-6 6"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.2a2.6 2.6 0 1 1 4.2 2.1c-.9.6-1.7 1.2-1.7 2.4"/><path d="M12 17h.01"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  terminal: '<path d="M4 6h16v12H4z"/><path d="M8 10l2.5 2.5L8 15"/><path d="M13 15h3"/>',
};

export function icon(name: keyof typeof paths | string, cls = ""): string {
  const body = paths[name] ?? paths.vault!;
  return `<svg class="icon ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

export const logo = (size = 30): string =>
  `<span class="brand-mark" style="width:${size}px;height:${size}px">${icon("vault")}</span>`;
