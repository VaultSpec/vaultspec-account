import { AccountClient, type Account, type Session } from '@vaultspec/account-client'

function solveInWorker(challenge: string, bits: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./pow.worker.ts', import.meta.url), { type: 'module' })
    worker.onmessage = (e) => { resolve(e.data as string); worker.terminate() }
    worker.onerror = (e) => { reject(e); worker.terminate() }
    worker.postMessage({ challenge, bits })
  })
}

export const client = new AccountClient({ baseUrl: '', app: 'web', device: 'web', solve: solveInWorker })

// Only the session tokens survive a reload (for this tab). The account key is never stored by these pages.
const KEY = 'vaultspec-account-session'
export const saveSession = (s: Session | null) => (s ? sessionStorage.setItem(KEY, JSON.stringify(s)) : sessionStorage.removeItem(KEY))
export const loadSession = (): Session | null => {
  try { return JSON.parse(sessionStorage.getItem(KEY) ?? 'null') } catch { return null }
}

export type SignedInState = { session: Session; account: Account }

export const mainAddress = (a: Account) => a.addresses.find((x) => x.main)?.address ?? a.recoveryEmail?.address ?? ''

export function errorText(err: unknown): string {
  if (err && typeof err === 'object' && 'message' in err) return String((err as Error).message)
  return 'Something went wrong. Try again.'
}

/** Rough strength for the meter: 0 (empty) to 4. The rule the apps enforce is 10 characters or more. */
export function passwordScore(pw: string): number {
  if (!pw) return 0
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length
  const words = pw.trim().split(/\s+/).length
  if (pw.length < 10) return 1
  if (pw.length >= 20 || (pw.length >= 16 && (classes >= 3 || words >= 4))) return 4
  if (pw.length >= 14 || (classes >= 3 && pw.length >= 12)) return 3
  return 2
}
export const SCORE_TEXT = ['', 'Too short: use at least 10 characters', 'Okay. Longer is stronger', 'Good', 'Strong']
