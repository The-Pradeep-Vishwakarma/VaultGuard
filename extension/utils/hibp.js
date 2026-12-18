// Have I Been Pwned breach check using k-Anonymity.
// Only the first 5 hex chars of the SHA-1 hash leave the browser.
const cache = new Map(); // prefix -> response text (avoids repeat calls during an audit)

export async function sha1Hex(text) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

// Returns how many times the password appears in known breaches (0 = not found)
export async function checkPassword(password) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  let body = cache.get(prefix);
  if (body === undefined) {
    // Add-Padding makes every response a similar size so the prefix can't be guessed from length
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'Add-Padding': 'true' } });
    if (!res.ok) throw new Error(`HIBP request failed (${res.status})`);
    body = await res.text();
    cache.set(prefix, body);
  }
  for (const line of body.split('\n')) {
    const [s, count] = line.trim().split(':');
    if (s === suffix) return parseInt(count, 10) || 0; // padded fake rows have count 0
  }
  return 0;
}
