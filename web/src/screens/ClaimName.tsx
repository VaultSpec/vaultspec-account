import { Check, Loader2, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { DOMAINS, nameFormatProblem, nameProblemText, normalizeName, type Domain } from '@vaultspec/account-client'
import { client, errorText, type SignedInState } from '../api'
import { ErrorBox } from '../bits'

/** An upgraded account picks its username and gets its VaultSpec addresses (spec §9 step 4). */
export function ClaimName({ state, onDone, onSkip }: { state: SignedInState; onDone: (s: SignedInState) => void; onSkip?: () => void }) {
  const [name, setName] = useState('')
  const [domain, setDomain] = useState<Domain>('vaultspecmail.com')
  const [status, setStatus] = useState<'idle' | 'checking' | 'ok' | string>('idle')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!name.trim()) { setStatus('idle'); return }
    const problem = nameFormatProblem(name)
    if (problem) { setStatus(nameProblemText[problem]); return }
    setStatus('checking')
    const t = setTimeout(async () => {
      const r = await client.checkName(name).catch(() => null)
      setStatus(!r ? 'Couldn’t check. Try again.' : r.status === 'available' ? 'ok' : r.status === 'taken' ? 'That name is taken.' : nameProblemText[r.problem])
    }, 350)
    return () => clearTimeout(t)
  }, [name])

  const claim = async () => {
    setBusy(true)
    setError('')
    try {
      onDone({ session: state.session, account: await client.claimUsername(state.session, name, domain) })
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="panel" onSubmit={(e) => { e.preventDefault(); if (status === 'ok') void claim() }}>
      <div><h2>Claim your VaultSpec address</h2>
        <p className="sub">Pick a username. It becomes your Mail address and a new way to sign in. {state.account.recoveryEmail?.address} stays your recovery email and still signs you in.</p></div>
      <ErrorBox>{error}</ErrorBox>
      <div className="field">
        <label htmlFor="claim">Username</label>
        <div className="handle">
          <input id="claim" value={name} onChange={(e) => setName(e.target.value)} autoCapitalize="none" spellCheck={false} autoFocus placeholder="yourname" aria-describedby="claim-status" />
          <span className="at">@</span>
          <select aria-label="Domain" value={domain} onChange={(e) => setDomain(e.target.value as Domain)}>{DOMAINS.map((d) => <option key={d}>{d}</option>)}</select>
        </div>
        <span id="claim-status" className="status" aria-live="polite">
          {status === 'checking' && <><Loader2 size={14} className="spin" /><span className="muted">Checking…</span></>}
          {status === 'ok' && <><Check size={15} color="var(--success)" /><span className="hint good">{normalizeName(name)}@{domain} is available</span></>}
          {status !== 'idle' && status !== 'checking' && status !== 'ok' && <><X size={15} color="var(--danger)" /><span className="hint bad">{status}</span></>}
        </span>
      </div>
      <button className="btn btn-primary btn-lg btn-block" disabled={status !== 'ok' || busy}>{busy ? 'Claiming…' : 'Claim address'}</button>
      {onSkip && <button type="button" className="btn btn-ghost" onClick={onSkip}>Not now</button>}
    </form>
  )
}
