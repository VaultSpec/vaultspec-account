import { AtSign, Check, KeyRound, LogOut, Mail, Plus, ShieldCheck, Star, Trash2 } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { canonical, DOMAINS, type Domain } from '@vaultspec/account-client'
import { client, errorText, mainAddress, passwordScore, type SignedInState } from '../api'
import { ErrorBox, Logo, Meter, PasswordInput } from '../bits'
import { ClaimName } from './ClaimName'

/** Aliases with a name other than the username on the free plan; the username's two addresses don't count (spec §2.5). */
const FREE_EXTRA_ALIASES = 1

export function AccountHome({ state, onChange, onSignOut }: { state: SignedInState; onChange: (s: SignedInState) => void; onSignOut: () => void }) {
  const { account, session } = state
  const [open, setOpen] = useState<null | 'address' | 'password' | 'email' | 'delete'>(null)
  const [toast, setToast] = useState('')
  const say = (text: string) => { setToast(text); setTimeout(() => setToast(''), 3500) }
  const setAccount = (patch: Partial<typeof account>) => onChange({ session, account: { ...account, ...patch } })
  const active = account.addresses.filter((a) => a.active)
  const own = (address: string) => canonical(address.split('@')[0]) === canonical(account.username ?? '')
  const extras = active.filter((a) => !own(a.address)).length
  const main = mainAddress(account)
  // name@vaultspecmail.com always stays on (spec §2.5)
  const guaranteed = (address: string) => {
    const [local, domain] = address.split('@')
    return domain === 'vaultspecmail.com' && canonical(local) === canonical(account.username ?? '')
  }

  if (!account.username) {
    return <Frame onSignOut={onSignOut} address={main}><ClaimName state={state} onDone={onChange} /></Frame>
  }

  return (
    <Frame onSignOut={onSignOut} address={main}>
      <div className="hello">
        <span className="mark" aria-hidden="true">{account.username[0].toUpperCase()}</span>
        <div><h1>{account.username}</h1><p className="muted">{main}</p></div>
      </div>

      <section className="card" aria-labelledby="addr-h">
        <div className="card-head"><h2 id="addr-h">Addresses</h2>
          {extras < FREE_EXTRA_ALIASES && <button className="btn btn-secondary btn-sm" onClick={() => setOpen(open === 'address' ? null : 'address')}><Plus size={15} />Add address</button>}
        </div>
        <p className="card-sub">Mail to any active address reaches you. Your free plan has your username on both domains, plus {FREE_EXTRA_ALIASES === 1 ? 'one alias' : `${FREE_EXTRA_ALIASES} aliases`} with another name; {extras} in use.</p>
        <ul className="list">
          {account.addresses.map((a) => (
            <li key={a.id}>
              <span className="ico"><AtSign size={16} /></span>
              <div className="grow"><div className="title truncate">{a.address}</div>
                <div className="desc">{a.main ? 'Main address: sends by default' : a.active ? (guaranteed(a.address) ? 'Alias: always on' : 'Alias: receives mail, can send') : 'Off: kept for you'}</div></div>
              {a.main ? <span className="chip main">Main</span> : (
                <div className="row">
                  {a.active && <button className="btn btn-ghost btn-sm" onClick={async () => { try { setAccount({ addresses: await client.setMainAddress(session, a.id) }); say(`${a.address} is now your main address`) } catch (e) { say(errorText(e)) } }}><Star size={14} />Make main</button>}
                  {a.active && !guaranteed(a.address) && <button className="btn btn-ghost btn-sm" onClick={async () => { try { setAccount({ addresses: await client.turnOffAddress(session, a.id) }); say('Address turned off') } catch (e) { say(errorText(e)) } }}>Turn off</button>}
                  {!a.active && (own(a.address) || extras < FREE_EXTRA_ALIASES) && <button className="btn btn-ghost btn-sm" onClick={async () => {
                    const [local, domain] = a.address.split('@')
                    try { setAccount({ addresses: await client.addAddress(session, local, domain as Domain) }); say('Address turned on') } catch (e) { say(errorText(e)) }
                  }}>Turn on</button>}
                </div>
              )}
            </li>
          ))}
        </ul>
        {open === 'address' && <AddAddress username={account.username} onAdded={(addresses) => { setAccount({ addresses }); setOpen(null); say('Address added') }} session={session} />}
      </section>

      <section className="card" aria-labelledby="sec-h">
        <div className="card-head"><h2 id="sec-h">Security</h2></div>
        <ul className="list">
          <Row icon={<KeyRound size={16} />} title="Password" desc="Unlocks every VaultSpec app. Changing it keeps all your data."
            action={<button className="btn btn-secondary btn-sm" onClick={() => setOpen(open === 'password' ? null : 'password')}>Change</button>} />
          {open === 'password' && <ChangePassword state={state} onDone={(s) => { onChange(s); setOpen(null); say('Password changed. Other devices were signed out.') }} />}
          <Row icon={<Mail size={16} />} title="Recovery email"
            desc={account.recoveryEmail ? `${account.recoveryEmail.address}${account.recoveryEmail.verified ? '' : ' · not confirmed yet'}` : 'None. Add one for security notices.'}
            action={<button className="btn btn-secondary btn-sm" onClick={() => setOpen(open === 'email' ? null : 'email')}>{account.recoveryEmail ? 'Change' : 'Add'}</button>} />
          {open === 'email' && <RecoveryEmail state={state} onDone={(acc) => { setAccount(acc); setOpen(null); say('Recovery email confirmed') }} />}
          <Row icon={<ShieldCheck size={16} />} title="Two-step sign-in"
            desc={account.twoFactor.totp ? `On · ${account.twoFactor.recoveryCodesLeft} recovery codes left` : 'Off. Turn it on in VaultSpec Pass or Authenticator.'}
            action={account.twoFactor.totp ? <span className="chip" style={{ color: 'var(--success)' }}><Check size={12} /> On</span> : null} />
        </ul>
      </section>

      <section className="card" aria-labelledby="del-h">
        <div className="card-head"><h2 id="del-h">Delete account</h2></div>
        <p className="card-sub">Deletes your account and its data in every VaultSpec app: Pass vaults, Authenticator backups and, later, mail and files. Your addresses can never be used again, by you or anyone else.</p>
        {open === 'delete' ? <DeleteAccount state={state} onDeleted={onSignOut} /> : (
          <div style={{ padding: '4px 20px 20px' }}><button className="btn btn-danger btn-sm" onClick={() => setOpen('delete')}><Trash2 size={15} />Delete account…</button></div>
        )}
      </section>
      {toast && <div className="toast" role="status"><Check size={16} color="var(--success)" />{toast}</div>}
    </Frame>
  )
}

function Frame({ children, onSignOut, address }: { children: ReactNode; onSignOut: () => void; address: string }) {
  return (
    <div className="home">
      <header className="home-bar">
        <span className="wordmark"><Logo size={26} />Account</span>
        <span className="grow" />
        <span className="muted truncate" style={{ fontSize: 13.5 }}>{address}</span>
        <button className="btn btn-ghost btn-sm" onClick={onSignOut}><LogOut size={15} />Sign out</button>
      </header>
      <main className="home-main">{children}</main>
    </div>
  )
}

const Row = ({ icon, title, desc, action }: { icon: ReactNode; title: string; desc: string; action: ReactNode }) => (
  <li><span className="ico">{icon}</span><div className="grow"><div className="title">{title}</div><div className="desc">{desc}</div></div>{action}</li>
)

function useRun() {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const run = async (work: () => Promise<void>) => {
    setBusy(true); setError('')
    try { await work() } catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }
  return { error, busy, run }
}

function AddAddress({ username, session, onAdded }: { username: string; session: SignedInState['session']; onAdded: (a: SignedInState['account']['addresses']) => void }) {
  const [name, setName] = useState(username)
  const [domain, setDomain] = useState<Domain>('vaultspec.me')
  const { error, busy, run } = useRun()
  return (
    <form className="inline-form" onSubmit={(e) => { e.preventDefault(); void run(async () => onAdded(await client.addAddress(session, name, domain))) }}>
      <ErrorBox>{error}</ErrorBox>
      <div className="handle">
        <input aria-label="Name" value={name} onChange={(e) => setName(e.target.value)} autoCapitalize="none" spellCheck={false} autoFocus />
        <span className="at">@</span>
        <select aria-label="Domain" value={domain} onChange={(e) => setDomain(e.target.value as Domain)}>{DOMAINS.map((d) => <option key={d}>{d}</option>)}</select>
      </div>
      <span className="hint">Your own name on the other domain, or a new name that becomes yours.</span>
      <div className="row"><button className="btn btn-primary btn-sm" disabled={busy || !name.trim()}>Add</button></div>
    </form>
  )
}

function ChangePassword({ state, onDone }: { state: SignedInState; onDone: (s: SignedInState) => void }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const { error, busy, run } = useRun()
  const ready = current && next.length >= 10 && next === confirm && passwordScore(next) >= 2
  return (
    <li style={{ display: 'block', padding: 0 }}>
      <form className="inline-form" onSubmit={(e) => { e.preventDefault(); if (ready) void run(async () => {
        const session = await client.changePassword(state, current, next)
        onDone({ session, account: state.account })
      }) }}>
        <ErrorBox>{error}</ErrorBox>
        <div className="field"><label htmlFor="cur">Current password</label><PasswordInput id="cur" value={current} onChange={setCurrent} autoComplete="current-password" autoFocus /></div>
        <div className="field"><label htmlFor="new">New password</label><PasswordInput id="new" value={next} onChange={setNext} autoComplete="new-password" /><Meter password={next} /></div>
        <div className="field"><label htmlFor="new2">Type it again</label><PasswordInput id="new2" value={confirm} onChange={setConfirm} autoComplete="new-password" />
          {confirm && confirm !== next && <span className="hint bad">The passwords don't match.</span>}</div>
        <div className="row"><button className="btn btn-primary btn-sm" disabled={!ready || busy}>{busy ? 'Changing…' : 'Change password'}</button></div>
      </form>
    </li>
  )
}

function RecoveryEmail({ state, onDone }: { state: SignedInState; onDone: (a: SignedInState['account']) => void }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [sent, setSent] = useState(false)
  const { error, busy, run } = useRun()
  return (
    <li style={{ display: 'block', padding: 0 }}>
      {sent ? (
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); void run(async () => onDone(await client.verifyRecoveryEmail(state.session, code.trim()))) }}>
          <ErrorBox>{error}</ErrorBox>
          <span className="hint">Enter the 6-digit code we sent to {email}.</span>
          <input className="input input-lg code" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" aria-label="Code" maxLength={6} autoFocus />
          <div className="row"><button className="btn btn-primary btn-sm" disabled={busy || code.trim().length !== 6}>Confirm</button></div>
        </form>
      ) : (
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); void run(async () => { await client.setRecoveryEmail(state.session, password, email.trim()); setSent(true) }) }}>
          <ErrorBox>{error}</ErrorBox>
          <div className="field"><label htmlFor="re">Recovery email</label><input id="re" className="input input-lg" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" autoFocus /></div>
          <div className="field"><label htmlFor="rp">Your password</label><PasswordInput id="rp" value={password} onChange={setPassword} autoComplete="current-password" /></div>
          <div className="row"><button className="btn btn-primary btn-sm" disabled={busy || !email.includes('@') || !password}>Send code</button></div>
        </form>
      )}
    </li>
  )
}

function DeleteAccount({ state, onDeleted }: { state: SignedInState; onDeleted: () => void }) {
  const [password, setPassword] = useState('')
  const [typed, setTyped] = useState('')
  const { error, busy, run } = useRun()
  const word = state.account.username ?? 'delete'
  return (
    <form className="inline-form" onSubmit={(e) => { e.preventDefault(); void run(async () => { await client.deleteAccount(state.session, password); onDeleted() }) }}>
      <ErrorBox>{error}</ErrorBox>
      <div className="field"><label htmlFor="dt">Type <span className="mono">{word}</span> to confirm</label><input id="dt" className="input input-lg" value={typed} onChange={(e) => setTyped(e.target.value)} autoCapitalize="none" spellCheck={false} /></div>
      <div className="field"><label htmlFor="dp">Your password</label><PasswordInput id="dp" value={password} onChange={setPassword} autoComplete="current-password" /></div>
      <div className="row"><button className="btn btn-danger btn-sm" disabled={busy || typed.trim().toLowerCase() !== word || !password}><Trash2 size={15} />{busy ? 'Deleting…' : 'Delete my account forever'}</button></div>
    </form>
  )
}
