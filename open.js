// Turns passkey and password into the file key, keeps that key on this device for a while, and hands over to sw.js, which decrypts the site.
const DAYS = 14
let info = null, again = false      // again: the key is already on this device, only the download is missing
const store = async (mode, fn) => {
  const d = await new Promise((ok, no) => { const r = indexedDB.open('cpa-lock', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error) })
  try { return await new Promise((ok, no) => { const t = d.transaction('k', mode), q = fn(t.objectStore('k')); t.oncomplete = () => ok(q.result); t.onerror = t.onabort = () => no(t.error) }) } finally { d.close() }
}
const load = async () => { const r = await fetch('key.json', { cache: 'no-store', signal: AbortSignal.timeout(20000) }); if (!r.ok) throw new Error('net'); return info = await r.json() }

const unlock = async (pw, { id, out }) => {
  const d = info.devices.find(x => x.id === id); if (!d) throw new Error('unknown')
  const half = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(d.iv), additionalData: utf(d.id) }, await lockKey(pw, out, un64(d.salt), d.iterations), un64(d.half)).catch(() => null); if (!half) return null
  const priv = await crypto.subtle.importKey('pkcs8', half, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const box = async (eph, iv, data, aad, use) => {
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: await crypto.subtle.importKey('raw', un64(eph), { name: 'ECDH', namedCurve: 'P-256' }, false, []) }, priv, 256)
    const k = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: join(un64(eph), un64(d.pub)), info: utf(use) }, await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, ['decrypt'])
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(iv), additionalData: utf(aad) }, k, un64(data))
  }
  // The AI keys of the account come along with the login; if they cannot be read, the site still opens.
  const a = info.ai?.for.find(x => x.id === d.id), ai = a ? await box(a.eph, a.iv, a.ct, 'ai|' + d.id, 'cpa-lock ai keys').then(x => ({ id: info.ai.id, ...JSON.parse(new TextDecoder().decode(x)) })).catch(() => null) : null
  return { raw: await box(d.eph, d.kiv, d.key, info.id, 'cpa-lock file key'), ai }
}

const settle = w => new Promise((ok, no) => { const f = () => w.state === 'redundant' ? no(new Error('net')) : w.state !== 'installing' && ok(); w.addEventListener('statechange', f); f() })
const enter = async () => {
  say('正在下载，第一次需要一点时间……')
  const tick = setInterval(async () => { const k = (await caches.keys()).filter(x => /^cpa-lock-[0-9a-f]{12}$/.test(x)).pop(), n = k ? (await (await caches.open(k)).keys()).length : 0; if (n) say(`正在下载，已完成 ${n} 个文件，请不要锁屏……`) }, 1000)
  try {
  // Without a network the browser refuses to register again; what is already installed will do.
  const reg = await navigator.serviceWorker.register('sw.js').catch(async e => { const r = await navigator.serviceWorker.getRegistration(); if (r?.active) return r; throw e })
  if (reg.installing) await settle(reg.installing)      // before update(), which waits behind the installation and hides its failure
  await Promise.race([reg.update().catch(() => { }), wait(8000)])
  const w = reg.installing || reg.waiting || reg.active; if (!w) throw new Error('net')
  await settle(w); clearInterval(tick); w.postMessage('now')
  for (let i = 0; i < 200 && w.state !== 'activated'; i++) await wait(50)
  sessionStorage.setItem('cpa-lock', Date.now()); location.reload()
  } finally { clearInterval(tick) }
}
const fail = e => { el('b').disabled = false; say(e?.name === 'NotAllowedError' ? 'passkey 没有确认，请再试一次。' : e?.message === 'prf' ? '这台设备的 passkey 不能用来解锁。请用登记时的那台设备，或同一个账号的设备。' : e?.message === 'net' || e?.name === 'TimeoutError' || e instanceof TypeError ? '没有连上网络，请再试一次。' : '没能打开，请再试一次。') }

if (!able) say(NO)
else {
  let wrong = 0, held = null      // the passkey's answer, so that a mistyped password does not ask for Face ID again
  el('f').addEventListener('submit', async e => {
    e.preventDefault(); el('b').disabled = true; say('正在核对……')
    try {
      if (again) return await enter()
      if (!info) { await load(); if (!info.devices.length) return location.replace('setup.html'); el('b').disabled = false; return say('连上了，请再按一次。') }      // a passkey needs a fresh tap after waiting
      if (!held) held = await passkey(info.devices.map(d => d.id))      // first, while the tap still counts
      const got = await unlock(el('p').value, held)
      if (!got) { if (info.devices.length > 1 || ++wrong > 1) { held = null; wrong = 0 } el('b').disabled = false; el('p').select(); return say('密码不对。') }
      await store('readwrite', s => s.put({ id: info.id, raw: got.raw, ai: got.ai, until: Date.now() + DAYS * 864e5 }, 'key')); navigator.storage?.persist?.().catch(() => { }); again = true; el('p').required = false
      await enter()
    } catch (x) { fail(x) }
  })
  Promise.all([load(), store('readonly', s => s.get('key')).catch(() => null)]).then(async ([j, k]) => {
    if (k && (k.id !== j.id || !(k.until > Date.now()))) await store('readwrite', s => s.delete('key')).catch(() => { })
    if (!j.devices.length) return location.replace('setup.html')
    // The key is already here but the page came straight from the server: go on without asking, once.
    if (k?.id === j.id && k.until > Date.now()) {
      again = true; el('p').required = false
      if (Date.now() - (+sessionStorage.getItem('cpa-lock') || 0) > 15000) return enter()
      say('已经登录，但内容还没有准备好。请过几分钟再按一次。')
    }
    el('b').disabled = false
    if (navigator.standalone === false && !again) say('建议先按“分享”→“加入主屏幕”，再从主屏幕打开和登录。Safari 和主屏幕的学习记录是分开的，Safari 里的七天不用可能会被清掉。')
  }).catch(fail)
}
