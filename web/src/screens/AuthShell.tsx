import { HardDrive, KeyRound, Mail, ShieldCheck, Video } from 'lucide-react'
import type { ReactNode } from 'react'
import { Logo, Wordmark } from '../bits'

const PRODUCTS = [
  { icon: KeyRound, name: 'Pass', desc: 'Passwords, passkeys and notes', live: true },
  { icon: ShieldCheck, name: 'Authenticator', desc: 'Two-step codes and sign-in approvals', live: true },
  { icon: Mail, name: 'Mail', desc: 'Your encrypted inbox', live: false },
  { icon: HardDrive, name: 'Drive', desc: 'Encrypted files', live: false },
  { icon: Video, name: 'Meet', desc: 'Private calls and meetings', live: false },
]

/** Sign-in, sign-up and recovery: what one account opens on the left, the form on the right. */
export function AuthShell({ top, children }: { top: ReactNode; children: ReactNode }) {
  return (
    <div className="shell">
      <aside className="brand">
        <Wordmark />
        <div style={{ position: 'relative', zIndex: 1 }}>
          <h1>One account for <em>everything</em> VaultSpec.</h1>
          <p className="lede">One password, end-to-end encrypted with post-quantum keys. We never see your password or your data.</p>
        </div>
        <ul className="products">
          {PRODUCTS.map(({ icon: Icon, name, desc, live }) => (
            <li key={name}>
              <span className="ico"><Icon size={17} /></span>
              <span><b>{name}</b><br /><span className="muted">{desc}</span></span>
              <span className={`tag${live ? ' live' : ''}`}>{live ? 'Available' : 'Coming'}</span>
            </li>
          ))}
        </ul>
        <div className="brand-foot">Open source · Encrypted on your device</div>
      </aside>
      <main className="main">
        <div className="topbar"><span className="mobile-only"><Logo size={26} /></span><span className="row">{top}</span></div>
        <div className="stage">{children}</div>
      </main>
    </div>
  )
}
