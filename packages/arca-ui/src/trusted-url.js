const AUTOMAGIK_ID_ORIGIN = 'https://id.automagik.si';

function trustedHttpsHref(value, origin) {
  if (typeof value !== 'string' || !value.startsWith(origin + '/') ||
      /[\s\\\u0000-\u001f\u007f]/.test(value)) return null;
  try {
    const url = new URL(value);
    return url.origin === origin && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}
