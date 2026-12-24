import { ArrowLeft, Check, Loader2, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { DOMAINS, nameFormatProblem, nameProblemText, normalizeName, type Domain } from '@vaultspec/account-client'
import { client, errorText, passwordScore, type SignedInState } from '../api'
import { ErrorBox, Meter, Note, PasswordInput } from '../bits'
import { AuthShell } from './AuthShell'
import { RecoveryKit } from './RecoveryKit'

type NameState = { kind: 'idle' } | { kind: 'checking' } | { kind: 'ok'; name: string } | { kind: 'bad'; text: string }

const STEPS = { checking: 'Checking this device', keys: 'Making your keys', creating: 'Creating your account' } as const

export function SignUp({ onSignedIn }: { onSignedIn: (s: SignedInState) => void }) {
  const [stage, setStage] = useState<'name' | 'password' | 'working' | 'kit'>('name')
  const [name, setName] = useState('')
  const [domain, setDomain] = useState<Domain>('vaultspecmail.com')
  const [nameState, setNameState] = useState<NameState>({ kind: 'idle' })
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [email, setEmail] = useState('')
  const [error, setError] = useState('')
  const [progress, setProgress] = useState<keyof typeof STEPS>('checking')
  const [made, setMade] = useState<{ state: SignedInState; recoveryKey: string } | null>(null)

  // Format rules at once; availability after a short pause
  useEffect(() => {
    if (!name.trim()) { setNameState({ kind: 'idle' }); return }
    const problem = nameFormatProblem(name)
    if (problem) { setNameState({ kind: 'bad', text: nameProblemText[problem] }); return }
    setNameState({ kind: 'checking' })
    const t = setTimeout(async () => {
      try {
        const r = await client.checkName(name)
        if (r.status === 'available') setNameState({ kind: 'ok', name: r.name })
        else if (r.status === 'taken') setNameState({ kind: 'bad', text: 'That name is taken.' })
        else setNameState({ kind: 'bad', text: nameProblemText[r.problem] })
      } catch (err) {
        setNameState({ kind: 'bad', text: errorText(err) })
      }
    }, 350)
    return () => clearTimeout(t)
  }, [name])

  const shown = normalizeName(name) || 'you'
  const other = DOMAINS.find((d) => d !== domain)!

  const create = async () => {
    setError('')
    setStage('working')
    try {
      const r = await client.signUp({ name, domain, password, recoveryEmail: email.trim() || undefined, onStep: setProgress })
      setMade({ state: { session: r.session, account: r.account }, recoveryKey: r.recoveryKey })
      setStage('kit')
    } catch (err) {
      setError(errorText(err))
      setStage((err as { code?: string }).code?.startsWith('name') ? 'name' : 'password')
    }
  }

  const top = <>Have an account? <a className="link" href="#/signin">Sign in</a></>

  if (stage === 'kit' && made) {
    return <AuthShell top={null}><RecoveryKit step="Step 3 of 3" recoveryKey={made.recoveryKey}
      address={made.state.account.addresses.find((a) => a.main)!.address} onDone={() => onSignedIn(made.state)} /></AuthShell>
  }

  if (stage === 'working') {
    const order = Object.keys(STEPS) as (keyof typeof STEPS)[]
    return (
      <AuthShell top={null}>
        <div className="panel" aria-live="polite">
          <div><h2>Setting things up</h2><p className="sub">Your keys are made and encrypted on this device. This takes a few seconds.</p></div>
          <div className="progress"><ol>
            {order.map((k, i) => {
              const at = order.indexOf(progress)
              const cls = i < at ? 'done' : i === at ? 'on' : ''
              return <li key={k} className={cls}>{i < at ? <Check size={17} color="var(--success)" /> : i === at ? <Loader2 size={17} className="spin" /> : <span style={{ width: 17 }} />}{STEPS[k]}</li>
            })}
          </ol></div>
        </div>
      </AuthShell>
    )
  }

  if (stage === 'password') {
    const score = passwordScore(password)
    const mismatch = confirm.length > 0 && confirm !== password
    const ready = password.length >= 10 && confirm === password
    return (
      <AuthShell top={top}>
        <form className="panel" onSubmit={(e) => { e.preventDefault(); if (ready) void create() }}>
          <button type="button" className="btn btn-ghost btn-sm" style={{ justifySelf: 'start', marginLeft: -12 }} onClick={() => setStage('name')}><ArrowLeft size={16} />{normalizeName(name)}@{domain}</button>
          <div><div className="step">Step 2 of 3</div><h2>Choose a password</h2>
            <p className="sub">It unlocks everything in your account. It never leaves this device, so we can't reset it for you.</p></div>
          <ErrorBox>{error}</ErrorBox>
          <input type="text" autoComplete="username" value={`${normalizeName(name)}@${domain}`} readOnly hidden />
          <div className="field"><label htmlFor="pw">Password</label>
            <PasswordInput id="pw" value={password} onChange={setPassword} autoComplete="new-password" autoFocus />
            <Meter password={password} /></div>
          <div className="field"><label htmlFor="pw2">Type it again</label>
            <PasswordInput id="pw2" value={confirm} onChange={setConfirm} autoComplete="new-password" />
            {mismatch && <span className="hint bad">The passwords don't match.</span>}</div>
          <div className="field"><label htmlFor="email">Recovery email <span className="faint" style={{ fontWeight: 400 }}>(optional)</span></label>
            <input id="email" className="input input-lg" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" />
            <span className="hint">For security notices and an extra check when you recover. It's never used to sign in.</span></div>
          <button className="btn btn-primary btn-lg btn-block" disabled={!ready || score < 2}>Create account</button>
        </form>
      </AuthShell>
    )
  }

  return (
    <AuthShell top={top}>
      <form className="panel" onSubmit={(e) => { e.preventDefault(); if (nameState.kind === 'ok') { setError(''); setStage('password') } }}>
        <div><div className="step">Step 1 of 3</div><h2>Create your VaultSpec account</h2>
          <p className="sub">Pick your name. It's your address for Mail and how you sign in to every VaultSpec app.</p></div>
        <ErrorBox>{error}</ErrorBox>
        <div className="field">
          <label htmlFor="name">Username</label>
          <div className="handle">
            <input id="name" value={name} onChange={(e) => setName(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus placeholder="yourname" maxLength={40} aria-describedby="name-status" />
            <span className="at">@</span>
            <select aria-label="Domain" value={domain} onChange={(e) => setDomain(e.target.value as Domain)}>
              {DOMAINS.map((d) => <option key={d} value={d}>{d}</option>)}
            </select>
          </div>
          <span id="name-status" className="status" aria-live="polite">
            {nameState.kind === 'checking' && <><Loader2 size={14} className="spin" /><span className="muted">Checking…</span></>}
            {nameState.kind === 'ok' && <><Check size={15} color="var(--success)" /><span className="hint good">Available</span></>}
            {nameState.kind === 'bad' && <><X size={15} color="var(--danger)" /><span className="hint bad">{nameState.text}</span></>}
            {nameState.kind === 'idle' && <span className="hint">Letters a–z, digits and . - _ · 3 to 32 characters</span>}
          </span>
        </div>
        <div className="preview" aria-label="Your addresses">
          <div className="addr"><span className="chip main">Main</span><b>{shown}@{domain}</b></div>
          {domain === 'vaultspec.me'
            ? <div className="addr"><span className="chip">Alias</span><span className="muted">Mail to <b style={{ color: 'var(--body)' }}>{shown}@vaultspecmail.com</b> arrives too</span></div>
            : <div className="addr"><span className="chip">Yours</span><span className="muted"><b style={{ color: 'var(--body)' }}>{shown}@{other}</b> is kept for you. Turn it on any time.</span></div>}
        </div>
        <Note>Your free account gets this name on both vaultspecmail.com and vaultspec.me, plus one more alias later. Dots, dashes and underscores don't make a different name: <span className="mono">asha.verma</span> and <span className="mono">ashaverma</span> are the same.</Note>
        <button className="btn btn-primary btn-lg btn-block" disabled={nameState.kind !== 'ok'}>Continue</button>
      </form>
    </AuthShell>
  )
}
