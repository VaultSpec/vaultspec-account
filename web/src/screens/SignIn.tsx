import { Loader2 } from 'lucide-react'
import { useState } from 'react'
import type { SignInResult } from '@vaultspec/account-client'
import { client, errorText, mainAddress, type SignedInState } from '../api'
import { ErrorBox, Note, PasswordInput } from '../bits'
import { AuthShell } from './AuthShell'
import { ClaimName } from './ClaimName'
import { RecoveryKit } from './RecoveryKit'

type Stage =
  | { kind: 'form' }
  | { kind: 'two-factor'; complete: Extract<SignInResult, { status: 'two_factor_required' }>['complete'] }
  | { kind: 'legacy-code'; via: 'code_sent' | 'totp_required' }
  | { kind: 'upgrading' }
  | { kind: 'kit'; state: SignedInState; recoveryKey: string }
  | { kind: 'claim'; state: SignedInState }

export function SignIn({ onSignedIn }: { onSignedIn: (s: SignedInState) => void }) {
  const [stage, setStage] = useState<Stage>({ kind: 'form' })
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const run = async (work: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try { await work() } catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }

  const submit = () => run(async () => {
    const r = await client.signIn(name, password)
    if (r.status === 'signed_in') return onSignedIn({ session: r.session, account: r.account })
    if (r.status === 'two_factor_required') { setCode(''); return setStage({ kind: 'two-factor', complete: r.complete }) }
    if (r.legacy) {
      // Maybe an account from before usernames: the old sign-in, then move it to the new one
      try {
        const step = await client.legacyStart(name.trim(), password)
        setCode('')
        return setStage({ kind: 'legacy-code', via: step.status })
      } catch { /* fall through to the same message */ }
    }
    setError('Wrong username or password.')
  })

  const finishLegacy = () => run(async () => {
    const session = await client.legacyFinish(name.trim(), password, code)
    setStage({ kind: 'upgrading' })
    try {
      const up = await client.upgrade(session, password)
      setStage({ kind: 'kit', state: { session, account: up.account }, recoveryKey: up.recoveryKey })
    } catch (err) {
      setStage({ kind: 'form' })
      throw err
    }
  })

  const top = <>New to VaultSpec? <a className="link" href="#/signup">Create an account</a></>

  if (stage.kind === 'kit') {
    return <AuthShell top={null}><RecoveryKit recoveryKey={stage.recoveryKey} address={mainAddress(stage.state.account)}
      step="Your account now uses the new sign-in" onDone={() => setStage({ kind: 'claim', state: stage.state })} /></AuthShell>
  }
  if (stage.kind === 'claim') {
    return <AuthShell top={null}><ClaimName state={stage.state} onDone={onSignedIn} onSkip={() => onSignedIn(stage.state)} /></AuthShell>
  }
  if (stage.kind === 'upgrading') {
    return <AuthShell top={null}><div className="panel" aria-live="polite"><h2>Updating your account</h2>
      <p className="sub">Moving you to the new sign-in, where your password never leaves your device. One moment.</p><Loader2 className="spin" /></div></AuthShell>
  }

  if (stage.kind === 'two-factor' || stage.kind === 'legacy-code') {
    const emailed = stage.kind === 'legacy-code' && stage.via === 'code_sent'
    return (
      <AuthShell top={top}>
        <form className="panel" onSubmit={(e) => {
          e.preventDefault()
          if (stage.kind === 'legacy-code') return void finishLegacy()
          void run(async () => onSignedIn(await stage.complete(code.trim())))
        }}>
          <div><h2>{emailed ? 'Check your email' : 'Two-step sign-in'}</h2>
            <p className="sub">{emailed ? `Enter the 6-digit code we sent to ${name.trim()}.` : 'Enter the code from your authenticator app, or one of your recovery codes.'}</p></div>
          <ErrorBox>{error}</ErrorBox>
          <input className="input input-lg code" value={code} onChange={(e) => setCode(e.target.value)} inputMode={emailed ? 'numeric' : 'text'}
            autoComplete="one-time-code" autoFocus aria-label="Code" placeholder="000000" maxLength={20} />
          <button className="btn btn-primary btn-lg btn-block" disabled={busy || code.trim().length < 6}>{busy ? 'Checking…' : 'Continue'}</button>
          <button type="button" className="btn btn-ghost" onClick={() => { setStage({ kind: 'form' }); setError('') }}>Back</button>
        </form>
      </AuthShell>
    )
  }

  return (
    <AuthShell top={top}>
      <form className="panel" onSubmit={(e) => { e.preventDefault(); void submit() }}>
        <div><h2>Sign in</h2><p className="sub">Use your VaultSpec username or address. Signed up with an email before? That works too.</p></div>
        <ErrorBox>{error}</ErrorBox>
        <div className="field"><label htmlFor="name">Username or email</label>
          <input id="name" className="input input-lg" value={name} onChange={(e) => setName(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus /></div>
        <div className="field">
          <div className="row between"><label className="label" htmlFor="pw">Password</label><a className="link" style={{ fontSize: 13 }} href="#/recover">Forgot password?</a></div>
          <PasswordInput id="pw" value={password} onChange={setPassword} autoComplete="current-password" />
        </div>
        <button className="btn btn-primary btn-lg btn-block" disabled={busy || !name.trim() || !password}>{busy ? <><Loader2 size={17} className="spin" />Signing in…</> : 'Sign in'}</button>
        <Note>Your password is checked without ever being sent to us.</Note>
      </form>
    </AuthShell>
  )
}
