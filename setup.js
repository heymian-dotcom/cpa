// Registers a device: makes a passkey and a key pair, locks the private half with passkey and password, and shows the code to hand over.
// The code holds nothing secret; it is published with the site anyway.
let cred = null, prf = null
const ITER = 600000, MIN = 8

const finish = async () => {
  say('正在生成登记码……')
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']), salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12)), id = to64(cred)
  const kek = await lockKey(el('p').value, prf, salt, ITER), half = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf(id) }, kek, await crypto.subtle.exportKey('pkcs8', pair.privateKey))
  const body = utf(JSON.stringify({ v: 1, id, salt: to64(salt), iterations: ITER, iv: to64(iv), half: to64(half), pub: to64(await crypto.subtle.exportKey('raw', pair.publicKey)) }))
  el('code').value = 'cpa-' + to64(join(body, (await crypto.subtle.digest('SHA-256', body)).slice(0, 6)))      // the last 6 bytes show whether it was copied whole
  try { localStorage.setItem('cpa-lock-code', JSON.stringify({ id, code: el('code').value })) } catch { }
  prf = null; el('p').value = el('p2').value = ''; el('f').hidden = true; el('done').hidden = false; say('')
}
const fail = e => {
  el('b').disabled = false
  say(e?.name === 'NotAllowedError' ? '没有完成，请再试一次。' : e?.message === 'prf' ? '这台设备的 passkey 不支持加密。iPhone 要 iOS 18 或以上，Mac 要 macOS 15 或以上，并且要存进系统自带的“密码”，不要存进其他密码软件。Windows 电脑不用登记：在登录页选“用手机”，再用 iPhone 扫码。' : '没能完成，请再试一次。')
}

if (!able) { el('b').disabled = true; say(NO) }
else {
  el('f').addEventListener('submit', async e => {
    e.preventDefault(); const p = el('p').value.normalize('NFKC').trim()
    if (!cred) {
      if (p.length < MIN) return say(`密码至少 ${MIN} 个字符。`)
      if (p !== el('p2').value.normalize('NFKC').trim()) return say('两次输入的密码不一样。')
    }
    el('b').disabled = true
    try {
      if (!cred) {
        say('请按提示建立 passkey……'); const label = 'CPA ' + new Date().toLocaleString('sv').slice(0, 16)
        const c = await navigator.credentials.create({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { id: location.hostname, name: 'CPA' }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: label, displayName: label }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, extensions: PRF } })
        const x = c.getClientExtensionResults().prf; if (!x?.enabled && !x?.results?.first) throw new Error('prf')
        cred = c.rawId; prf = x.results?.first || null; el('p').readOnly = el('p2').readOnly = true
        // Some browsers give the output only when the passkey is used, and want a fresh tap for that.
        if (!prf) { el('b').disabled = false; el('b').textContent = '再确认一次'; return say('passkey 建好了。请再按一次，用它确认。') }
      } else prf = (await passkey([to64(cred)])).out
      await finish()
    } catch (x) { fail(x) }
  })
  // A code made here that has not been let in yet is shown again: the page may have been reloaded before it was pasted.
  const old = (() => { try { return JSON.parse(localStorage.getItem('cpa-lock-code')) } catch { return null } })()
  if (old?.code) fetch('key.json', { cache: 'no-store' }).then(r => r.json()).then(j => j.devices.some(d => d.id === old.id), () => false).then(known => {
    if (known || cred || el('b').disabled || el('p').value) return
    el('code').value = old.code; el('f').hidden = true; el('done').hidden = el('anew').hidden = false
  })
  el('anew').addEventListener('click', () => { localStorage.removeItem('cpa-lock-code'); location.reload() })
  el('copy').addEventListener('click', async () => { try { await navigator.clipboard.writeText(el('code').value); say('已复制。') } catch { el('code').select(); say('请长按上面的文字复制。') } })
}
