import { randomBytes } from 'node:crypto'
import type { SafeRequestProjection } from './proxy.ts'

export type GuardMode = 'enforce' | 'observe'
type Resolution = 'allow' | 'deny' | 'timeout' | 'cancelled' | 'unsupported'
export type GuardLog = { mode: GuardMode; id?: string; result: Resolution | 'observe' | 'manual'; ms: number }

export const HOLD_MS = 2_000
const DRIVER_LEASE_MS = 5_000
const MAX_PENDING = 64
const MAX_PROJECTION_BYTES = 12 * 1024

type Offer = { id: string; remainingMs: number; request: SafeRequestProjection }
type Ticket = {
  start: number
  delivered: boolean
  request?: SafeRequestProjection
  finish: (result: Resolution) => boolean
}

// One instance per session. A slot covers the entire capture, not just time spent
// waiting for a reader. Resolving a slot runs its one final check/dispatch inline:
// no allow token or promise continuation can survive a change of authority.
export class Guard {
  readonly mode: GuardMode
  private pending = new Map<string, Ticket>()
  private wake?: () => void
  private phase: 'agent' | 'manual' | 'stopped' = 'agent'
  private epoch = 0
  private handedOff = false
  private expiresAt = Infinity
  private driverUntil = Infinity

  constructor(mode: GuardMode) {
    if (mode !== 'enforce' && mode !== 'observe') throw new Error('invalid guard mode')
    this.mode = mode
  }

  get manual() { return this.phase === 'manual' }
  get wasManual() { return this.handedOff }
  get stopped() { return this.phase === 'stopped' }
  get generation() { return this.epoch }
  get expired() { return performance.now() >= Math.min(this.expiresAt, this.driverUntil) }

  setLifetime(ms: number) {
    this.expiresAt = performance.now() + ms
  }

  renewDriver() {
    if (!this.manual || this.expired) return false
    this.driverUntil = performance.now() + DRIVER_LEASE_MS
    return true
  }

  cancelAll() {
    this.epoch++
    for (const item of [...this.pending.values()]) item.finish('cancelled')
  }

  takeover() {
    if (this.phase !== 'agent') throw new Error('guard inactive')
    this.cancelAll()
    this.handedOff = true
    this.phase = 'manual'
    this.driverUntil = performance.now() + DRIVER_LEASE_MS
    this.wake?.()
  }

  stop() {
    this.phase = 'stopped'
    this.cancelAll()
    this.wake?.()
  }

  begin(start: number, done?: (result: Resolution, id: string) => boolean) {
    if (this.phase !== 'agent' || this.expired || this.pending.size >= MAX_PENDING) return
    const id = randomBytes(16).toString('hex')
    const finish = (result: Resolution) => {
      if (!this.pending.delete(id)) return false
      clearTimeout(timer)
      return done?.(result, id) ?? true
    }
    const timer = setTimeout(() => finish('timeout'), Math.max(1, start + HOLD_MS - performance.now()))
    timer.unref()
    const item: Ticket = { start, finish, delivered: false }
    this.pending.set(id, item)
    return {
      id,
      cancel: () => finish('cancelled'),
      reject: () => finish('unsupported'),
      offer: (request: SafeRequestProjection) => {
        if (!this.pending.has(id) || item.request || item.delivered) return false
        if (Buffer.byteLength(JSON.stringify(request)) > MAX_PROJECTION_BYTES) {
          finish('unsupported')
          return false
        }
        if (this.expired) {
          finish('cancelled')
          return false
        }
        if (performance.now() - start >= HOLD_MS) {
          finish('timeout')
          return false
        }
        item.request = request
        this.wake?.()
        return true
      },
    }
  }

  private take() {
    const requests: Offer[] = []
    for (const [id, item] of this.pending) {
      if (!item.request) continue
      if (this.expired) {
        item.finish('cancelled')
        continue
      }
      const remainingMs = Math.floor(item.start + HOLD_MS - performance.now())
      if (remainingMs <= 0) {
        item.finish('timeout')
        continue
      }
      requests.push({ id, remainingMs, request: item.request })
      item.request = undefined
      item.delivered = true
      if (requests.length === 8) break
    }
    return { requests }
  }

  async poll(signal?: AbortSignal): Promise<{ requests: Offer[] }> {
    if (signal?.aborted || this.phase !== 'agent' || this.expired) return { requests: [] }
    const batch = this.take()
    if (batch.requests.length) return batch
    if (this.wake) throw Object.assign(new Error('poll already pending'), { status: 409 })
    return new Promise(resolve => {
      const finish = () => {
        this.wake = undefined
        clearTimeout(timer)
        signal?.removeEventListener('abort', finish)
        resolve(signal?.aborted ? { requests: [] } : this.take())
      }
      const timer = setTimeout(finish, 10_000)
      this.wake = finish
      signal?.addEventListener('abort', finish, { once: true })
    })
  }

  abandon(id: string) {
    this.pending.get(id)?.finish('cancelled')
  }

  answer(id: string, action: 'allow' | 'deny'): boolean {
    const item = this.pending.get(id)
    if (!item?.delivered || this.phase !== 'agent') return false
    if (this.expired) {
      item.finish('cancelled')
      return false
    }
    if (performance.now() - item.start >= HOLD_MS) {
      item.finish('timeout')
      return false
    }
    if (action !== 'allow' && action !== 'deny') {
      item.finish('deny')
      return false
    }
    return item.finish(action)
  }
}
