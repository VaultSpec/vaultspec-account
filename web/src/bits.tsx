import { AlertCircle, Eye, EyeOff, Info } from 'lucide-react'
import { useId, useState, type ReactNode } from 'react'
import { passwordScore, SCORE_TEXT } from './api'

const BARS: [number, number, number][] = [
  [19, 37, 34], [25, 33, 42], [31, 28, 52], [37, 23, 62], [43, 18, 72], [49, 15, 78],
  [55, 15, 78], [61, 18, 72], [67, 23, 62], [73, 28, 52], [79, 33, 42], [85, 37, 34],
]

export function Logo({ size = 30 }: { size?: number }) {
  const id = useId().replace(/:/g, '')
  return (
    <svg width={size} height={size} viewBox="0 0 108 108" aria-hidden="true">
      <defs>
        <linearGradient id={`g${id}`} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#FF5A36" /><stop offset="1" stopColor="#FF2E7E" /></linearGradient>
        <mask id={`m${id}`}>
          <rect width="108" height="108" fill="#fff" />
          <circle cx="54" cy="47" r="7.5" fill="#000" />
          <polygon points="51,50 57,50 59.5,70 48.5,70" fill="#000" />
        </mask>
      </defs>
      <rect width="108" height="108" rx="24.3" fill={`url(#g${id})`} />
      <g transform="translate(54 54) scale(0.75) translate(-54 -54)" fill="#fff" mask={`url(#m${id})`}>
        {BARS.map(([x, y, h]) => <rect key={x} x={x} y={y} width="4" height={h} rx="2" />)}
      </g>
    </svg>
  )
}

export const Wordmark = () => <span className="wordmark"><Logo size={28} />VaultSpec</span>

export const ErrorBox = ({ children }: { children: ReactNode }) =>
  children ? <div className="err" role="alert"><AlertCircle size={18} color="var(--danger)" /><div>{children}</div></div> : null

export const Note = ({ children }: { children: ReactNode }) => <div className="note"><Info size={17} color="var(--muted)" /><div>{children}</div></div>

export function PasswordInput({ id, value, onChange, autoComplete, placeholder, autoFocus }: {
  id: string; value: string; onChange: (v: string) => void; autoComplete: string; placeholder?: string; autoFocus?: boolean
}) {
  const [shown, setShown] = useState(false)
  return (
    <div className="pw">
      <input id={id} className="input input-lg" type={shown ? 'text' : 'password'} value={value} autoComplete={autoComplete}
        placeholder={placeholder} autoFocus={autoFocus} onChange={(e) => onChange(e.target.value)} spellCheck={false} />
      <button type="button" className="icon-btn" onClick={() => setShown(!shown)} aria-label={shown ? 'Hide password' : 'Show password'}>
        {shown ? <EyeOff size={17} /> : <Eye size={17} />}
      </button>
    </div>
  )
}

export function Meter({ password }: { password: string }) {
  const score = passwordScore(password)
  return (
    <div className="stack" style={{ gap: 6 }}>
      <div className="meter" data-score={score} aria-hidden="true"><i /><i /><i /><i /></div>
      <span className={`hint${score === 1 ? ' bad' : ''}`} aria-live="polite">{SCORE_TEXT[score] || 'A few random words make a strong password you can remember.'}</span>
    </div>
  )
}
