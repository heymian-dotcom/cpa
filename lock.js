// Shared by the login page and the registration page. Two things open the site: a passkey (its PRF output, which needs Face ID or
// Touch ID on the owner's device) and a password. Neither is enough alone, and neither ever leaves the device.
const el = id => document.getElementById(id), say = t => { el('m').textContent = t }, wait = ms => new Promise(r => setTimeout(r, ms))
const utf = s => new TextEncoder().encode(s), join = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.byteLength, 0)); let i = 0; for (const x of a) { o.set(new Uint8Array(x), i); i += x.byteLength } return o }
const to64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), un64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
const PRF = { prf: { eval: { first: utf('cpa-lock passkey v1') } } }, able = 'serviceWorker' in navigator && window.isSecureContext && window.indexedDB && window.DecompressionStream && window.PublicKeyCredential
const NO = '这个浏览器打不开。请用新版的 Safari 或 Chrome，不要用无痕模式或聊天软件里的浏览器。'

// The key that locks the private key: password stretched, then mixed with the passkey output.
const lockKey = async (pw, prf, salt, iterations) => {
  const slow = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, await crypto.subtle.importKey('raw', utf(pw.normalize('NFKC').trim()), 'PBKDF2', false, ['deriveBits']), 256)
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: utf('cpa-lock password and passkey') }, await crypto.subtle.importKey('raw', join(slow, prf), 'HKDF', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
}
// Asks for the passkey. ids: the registered ones. Returns which one answered and its output.
const passkey = async ids => {
  const c = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname, userVerification: 'required', allowCredentials: ids.map(id => ({ type: 'public-key', id: un64(id) })), extensions: PRF } })
  const out = c.getClientExtensionResults().prf?.results?.first; if (!out) throw new Error('prf'); return { id: to64(c.rawId), out }
}

el('s')?.addEventListener('change', e => { for (const i of ['p', 'p2']) if (el(i)) el(i).type = e.target.checked ? 'text' : 'password' })
