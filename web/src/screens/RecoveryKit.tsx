import { Check, Copy, Download } from 'lucide-react'
import { useState } from 'react'

/** The recovery key, shown once. Continue unlocks only after the person says it's saved. */
export function RecoveryKit({ recoveryKey, address, onDone, step }: { recoveryKey: string; address: string; onDone: () => void; step?: string }) {
  const [saved, setSaved] = useState(false)
  const [copied, setCopied] = useState(false)
  const groups = recoveryKey.split('-')
  const copy = async () => {
    await navigator.clipboard.writeText(recoveryKey)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }
  const download = () => {
    const text = `VaultSpec recovery key\n\nAccount: ${address}\nRecovery key: ${recoveryKey}\n\nThis key lets you back into your account if you forget your password, without losing anything.\nKeep it somewhere safe and private. VaultSpec can't see it or send it to you again.\n`
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    const a = Object.assign(document.createElement('a'), { href: url, download: 'VaultSpec recovery key.txt' })
    a.click()
    URL.revokeObjectURL(url)
  }
  return (
    <div className="panel wide">
      <div>
        {step && <div className="step">{step}</div>}
        <h2>Save your recovery key</h2>
        <p className="sub">If you forget your password, this key gets you back in without losing anything. We can't see it, and we can't send it to you again.</p>
      </div>
      <div className="kit">
        <span className="label">Recovery key for {address}</span>
        <div className="key" aria-label={`Recovery key ${recoveryKey}`}>
          {[groups.slice(0, 7), groups.slice(7)].map((row, r) => <div key={r} className="key-row">{row.map((g, i) => <span key={i}>{g}</span>)}</div>)}
        </div>
        <div className="row">
          <button className="btn btn-secondary btn-sm" onClick={copy}>{copied ? <Check size={15} /> : <Copy size={15} />}{copied ? 'Copied' : 'Copy'}</button>
          <button className="btn btn-secondary btn-sm" onClick={download}><Download size={15} />Download</button>
        </div>
      </div>
      <label className="check"><input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />I saved my recovery key somewhere safe, like a password manager or a printed copy.</label>
      <button className="btn btn-primary btn-lg btn-block" disabled={!saved} onClick={onDone}>Continue</button>
    </div>
  )
}
