import { useEffect, useState } from 'react'
import { client, loadSession, saveSession, type SignedInState } from './api'
import { AccountHome } from './screens/Account'
import { Recover } from './screens/Recover'
import { SignIn } from './screens/SignIn'
import { SignUp } from './screens/SignUp'

const route = () => window.location.hash.replace(/^#\/?/, '') || 'signin'

export function App() {
  const [path, setPath] = useState(route())
  const [state, setState] = useState<SignedInState | null>(null)
  const [restoring, setRestoring] = useState(Boolean(loadSession()))

  useEffect(() => {
    const on = () => setPath(route())
    window.addEventListener('hashchange', on)
    return () => window.removeEventListener('hashchange', on)
  }, [])

  // Back after a reload: the session tokens are in this tab's storage
  useEffect(() => {
    const session = loadSession()
    if (!session) return
    ;(async () => {
      try {
        const fresh = await client.refresh(session)
        saveSession(fresh)
        setState({ session: fresh, account: await client.getAccount(fresh) })
      } catch {
        saveSession(null)
      } finally {
        setRestoring(false)
      }
    })()
  }, [])

  const signedIn = (s: SignedInState) => {
    saveSession(s.session)
    setState(s)
    window.location.hash = '#/'
  }
  const change = (s: SignedInState) => { saveSession(s.session); setState(s) }
  const signOut = () => {
    if (state) void client.signOut(state.session)
    saveSession(null)
    setState(null)
    window.location.hash = '#/signin'
  }

  if (restoring) return null
  if (state) return <AccountHome state={state} onChange={change} onSignOut={signOut} />
  if (path === 'signup') return <SignUp onSignedIn={signedIn} />
  if (path === 'recover') return <Recover onSignedIn={signedIn} />
  return <SignIn onSignedIn={signedIn} />
}
