const THEME_KEY = 'arca-theme';
const isTheme = (value) => value === 'light' || value === 'dark';

export function resolveTheme(preference, systemDark) {
  return isTheme(preference) ? preference : systemDark ? 'dark' : 'light';
}

export function installTheme(root, toggle) {
  const view = root.ownerDocument.defaultView;
  const system = view.matchMedia('(prefers-color-scheme: dark)');
  let preference;
  try {
    preference = view.localStorage.getItem(THEME_KEY);
  } catch {
    // Theme switching also works when storage is unavailable.
  }

  function apply() {
    const theme = resolveTheme(preference, system.matches);
    root.dataset.theme = theme;
    toggle?.setAttribute('aria-pressed', String(theme === 'dark'));
  }

  toggle?.addEventListener('click', () => {
    preference = root.dataset.theme === 'dark' ? 'light' : 'dark';
    apply();
    try {
      view.localStorage.setItem(THEME_KEY, preference);
    } catch {
      // Keep this selection for the current page.
    }
  });
  system.addEventListener('change', apply);
  apply();
}
