import { useState } from 'react'
import { parseRecoveryKey } from '@vaultspec/account-client'
import { client, errorText, passwordScore, type SignedInState } from '../api'
import { ErrorBox, Meter, Note, PasswordInput } from '../bits'
import { AuthShell } from './AuthShell'

type Verified = { accountId: string; recoveryToken: string; accountKey: Uint8Array }

export function Recover({ onSignedIn }: { onSignedIn: (s: SignedInState) => void }) {
  const [stage, setStage] = useState<'key' | 'code' | 'password'>('key')
  const [name, setName] = useState('')
  const [key, setKey] = useState('')
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [verified, setVerified] = useState<Verified | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const run = async (work: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try { await work() } catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }

  const check = (withCode?: string) => run(async () => {
    const r = await client.startRecovery(name, key, withCode)
    if (r.status === 'code_sent') { setStage('code'); return }
    setVerified(r)
    setStage('password')
  })

  const top = <>Remembered it? <a className="link" href="#/signin">Sign in</a></>

  if (stage === 'password' && verified) {
    const ready = password.length >= 10 && password === confirm && passwordScore(password) >= 2
    return (
      <AuthShell top={top}>
        <form className="panel" onSubmit={(e) => { e.preventDefault(); if (ready) void run(async () => {
          const s = await client.finishRecovery(verified, password)
          onSignedIn({ session: s.session, account: s.account })
        }) }}>
          <div><h2>Choose a new password</h2><p className="sub">Your recovery key checked out. Everything in your account stays as it is. Other devices will be signed out.</p></div>
          <ErrorBox>{error}</ErrorBox>
          <div className="field"><label htmlFor="pw">New password</label><PasswordInput id="pw" value={password} onChange={setPassword} autoComplete="new-password" autoFocus /><Meter password={password} /></div>
          <div className="field"><label htmlFor="pw2">Type it again</label><PasswordInput id="pw2" value={confirm} onChange={setConfirm} autoComplete="new-password" />
            {confirm && confirm !== password && <span className="hint bad">The passwords don't match.</span>}</div>
          <button className="btn btn-primary btn-lg btn-block" disabled={!ready || busy}>{busy ? 'Saving…' : 'Set password and sign in'}</button>
        </form>
      </AuthShell>
    )
  }

  if (stage === 'code') {
    return (
      <AuthShell top={top}>
        <form className="panel" onSubmit={(e) => { e.preventDefault(); void check(code.trim()) }}>
          <div><h2>Check your recovery email</h2><p className="sub">For extra safety we sent a 6-digit code to your recovery email.</p></div>
          <ErrorBox>{error}</ErrorBox>
          <input className="input input-lg code" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus aria-label="Code" placeholder="000000" maxLength={6} />
          <button className="btn btn-primary btn-lg btn-block" disabled={busy || code.trim().length !== 6}>Continue</button>
        </form>
      </AuthShell>
    )
  }

  const keyOk = parseRecoveryKey(key) !== null
  return (
    <AuthShell top={top}>
      <form className="panel" onSubmit={(e) => { e.preventDefault(); void check() }}>
        <div><h2>Forgot your password?</h2><p className="sub">Use the recovery key you saved when you created your account. Nothing in your account is lost.</p></div>
        <ErrorBox>{error}</ErrorBox>
        <div className="field"><label htmlFor="name">Username or email</label>
          <input id="name" className="input input-lg" value={name} onChange={(e) => setName(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus /></div>
        <div className="field"><label htmlFor="key">Recovery key</label>
          <textarea id="key" className="input mono" style={{ height: 84, padding: 12, resize: 'none', letterSpacing: '.05em' }} value={key} onChange={(e) => setKey(e.target.value)} spellCheck={false} autoCapitalize="characters" placeholder="XXXX-XXXX-XXXX-…" />
          {key.trim() && !keyOk && <span className="hint">A recovery key is 52 letters and digits, in groups of 4.</span>}</div>
        <button className="btn btn-primary btn-lg btn-block" disabled={busy || !name.trim() || !keyOk}>{busy ? 'Checking…' : 'Continue'}</button>
        <Note>No recovery key? Without it or your password, the account can't be opened: we never have a copy of your keys.</Note>
      </form>
    </AuthShell>
  )
}
