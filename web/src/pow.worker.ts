// Solves the sign-up proof of work off the main thread.
import { solveChallenge } from '../../client/src/protocol.ts'

self.onmessage = (e: MessageEvent<{ challenge: string; bits: number }>) => {
  self.postMessage(solveChallenge(e.data.challenge, e.data.bits))
}
