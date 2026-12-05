export interface BunkerInfo {
  mode: string
  url: string
  npub: string
  bunker_relays: string[]
  frost_relays: string[]
  group: string | null
  threshold: string | null
  error: string | null
}

export interface Share {
  name: string
  group: string
  identifier: number
  threshold: number
  total_shares: number
  sign_count: number
  created_at: number
  last_used: number | null
  did_backup: boolean
  active: boolean
}

export interface SigningEntry {
  timestamp_ms: number
  session: string
  operation: string
  participants: number[]
  our_index: number
}

export interface PinRejectionEntry {
  timestamp_ms: number
  relay_host: string
  reason: string
  detail: string
}

export interface LogEvent {
  type: 'log'
  app: string
  action: string
  success: boolean
  detail: string | null
}

export interface ApprovalEvent {
  type: 'approval'
  id: number
  app: string
  method: string
  kind: number | null
  preview: string | null
  // NIP-98 (kind 27235) HTTP-auth target, so the operator does not approve a
  // blind bearer credential. null for non-27235 requests; url/method stay paired.
  http_auth: { url: string | null; method: string | null } | null
}

export type ServerEvent = LogEvent | ApprovalEvent

const TOKEN_KEY = 'keep_web_auth_token'

let authToken: string =
  (typeof localStorage !== 'undefined' && localStorage.getItem(TOKEN_KEY)) || ''

export function setAuthToken(token: string): void {
  authToken = token.trim()
  if (typeof localStorage !== 'undefined') localStorage.setItem(TOKEN_KEY, authToken)
}

export function hasAuthToken(): boolean {
  return authToken.length > 0
}

/** `fetch` wrapper that attaches the bearer token to every API call. */
async function api(input: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers)
  if (authToken) headers.set('authorization', `Bearer ${authToken}`)
  return fetch(input, { ...init, headers })
}

/** A failed request that carries its HTTP status, so callers decide on the
 * status rather than on text the server echoed (a hash or URL can contain
 * "401"). */
export class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
  }
}

/** The error for a failed response: the server's message when `body` is set
 * and it sent one, else `what` and the status. */
async function fail(r: Response, what: string, body = true): Promise<HttpError> {
  const text = body ? await r.text() : ''
  return new HttpError(text || `${what}: ${r.status}`, r.status)
}

export async function getBunker(): Promise<BunkerInfo> {
  const r = await api('/api/bunker')
  if (!r.ok) throw await fail(r, 'bunker', false)
  return r.json()
}

export async function getShares(): Promise<Share[]> {
  const r = await api('/api/shares')
  if (!r.ok) throw await fail(r, 'shares', false)
  return r.json()
}

export async function importShare(
  data: string,
  passphrase: string,
  name: string,
): Promise<string | null> {
  const r = await api('/api/shares/import', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ data, passphrase, name: name || null }),
  })
  if (!r.ok && r.status !== 204) {
    throw await fail(r, 'import failed')
  }
  if (r.status === 200) {
    const body = await r.json()
    return typeof body?.warning === 'string' ? body.warning : null
  }
  return null
}

export async function exportShare(
  group: string,
  identifier: number,
  passphrase: string,
): Promise<string> {
  const r = await api('/api/shares/export', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ group, identifier, passphrase }),
  })
  if (!r.ok) throw await fail(r, 'export failed')
  return (await r.json()).export
}

export async function renameShare(
  group: string,
  identifier: number,
  name: string,
): Promise<void> {
  const r = await api('/api/shares/rename', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ group, identifier, name }),
  })
  if (!r.ok && r.status !== 204) {
    throw await fail(r, 'rename failed')
  }
}

export async function deleteShare(group: string, identifier: number): Promise<void> {
  const r = await api('/api/shares/delete', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ group, identifier }),
  })
  if (!r.ok && r.status !== 204) {
    throw await fail(r, 'delete failed')
  }
}

export async function setActiveGroup(group: string): Promise<{ restarting: boolean }> {
  const r = await api('/api/active-group', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ group }),
  })
  if (!r.ok) {
    throw await fail(r, 'switch group failed')
  }
  return r.json()
}

export async function getSigningLog(): Promise<{
  verified: boolean
  entries: SigningEntry[]
  pin_rejections: PinRejectionEntry[]
}> {
  const r = await api('/api/signing-log')
  if (!r.ok) throw await fail(r, 'signing log', false)
  return r.json()
}

export interface PeerInfo {
  share_index: number
  name: string | null
  online: boolean
}

export interface PeersResponse {
  peers: PeerInfo[]
  online: number
}

export async function getPeers(): Promise<PeersResponse> {
  const r = await api('/api/peers')
  if (!r.ok) throw await fail(r, 'peers', false)
  return r.json()
}

export interface KillswitchStatus {
  enabled: boolean
  retired: boolean
}

export async function getKillswitch(): Promise<KillswitchStatus> {
  const r = await api('/api/killswitch')
  if (!r.ok) throw await fail(r, 'killswitch', false)
  return r.json()
}

export async function setKillswitch(enabled: boolean): Promise<KillswitchStatus> {
  const r = await api('/api/killswitch', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ enabled }),
  })
  if (!r.ok) throw await fail(r, 'killswitch', false)
  return r.json()
}

export interface RelayPinHost {
  host: string
  pins: string[]
}

export interface RelayPins {
  strict: boolean
  hosts: RelayPinHost[]
}

export interface RelayObservation {
  relay: string
  observed: string
}

export interface RelayPinProbe {
  host: string
  /** The key each configured relay of the host presents now. */
  relays: RelayObservation[]
  /** The key every one of them presents, or null when they differ. */
  observed: string | null
  pins: string[]
  /** Every relay presents a key on record. */
  matches: boolean
}

export interface RelayPinChange {
  host: string
  old: string[]
  new: string | null
  restart_required: boolean
  /** What happened, for the operator. */
  message: string
}

export async function getRelayPins(): Promise<RelayPins> {
  const r = await api('/api/relay-pins')
  if (!r.ok) throw await fail(r, 'relay pins')
  return r.json()
}

async function relayPinAction<T>(path: string, body: object): Promise<T> {
  const r = await api(`/api/relay-pins/${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!r.ok) throw await fail(r, `relay pin ${path}`)
  return r.json()
}

/** Reads the key each configured relay of `host` presents now, without trusting it. */
export function probeRelayPin(host: string): Promise<RelayPinProbe> {
  return relayPinAction('probe', { host })
}

/**
 * Trusts `hash` for `host` in place of its pins. The server probes again and
 * refuses unless every relay of the host still presents exactly this key.
 */
export function replaceRelayPin(host: string, hash: string): Promise<RelayPinChange> {
  return relayPinAction('replace', { host, hash })
}

/**
 * Drops the pins for `host`, and the server probes its relays at once to pin
 * the key they present now. `message` says whether that worked.
 */
export function clearRelayPin(host: string): Promise<RelayPinChange> {
  return relayPinAction('clear', { host })
}

/** Mints a single-use ticket authorizing one WebSocket upgrade. */
export async function getWsTicket(): Promise<string> {
  const r = await api('/api/ws-ticket', { method: 'POST' })
  if (!r.ok) throw await fail(r, 'ws-ticket', false)
  return (await r.json()).ticket
}

export async function resolveApproval(id: number, approve: boolean): Promise<void> {
  const r = await api(`/api/approvals/${id}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ approve }),
  })
  if (!r.ok && r.status !== 204) throw await fail(r, 'approval', false)
}

export interface EventStream {
  close(): void
}

/**
 * Subscribe to the live event stream, auto-reconnecting with exponential
 * backoff (1s→30s, reset on connect). `onStatus(connected)` lets the UI show
 * connection state. Returns a handle whose `close()` stops reconnection.
 */
export function connectEvents(
  onEvent: (e: ServerEvent) => void,
  onStatus?: (connected: boolean) => void,
): EventStream {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws'
  let ws: WebSocket | null = null
  let stopped = false
  let backoff = 1000
  let timer: ReturnType<typeof setTimeout> | undefined

  const retry = () => {
    if (stopped) return
    timer = setTimeout(connect, backoff)
    backoff = Math.min(backoff * 2, 30000)
  }

  // Browsers cannot set headers on a WebSocket, so each connection first mints
  // a single-use ticket over the authed API and passes that in the URL instead
  // of the durable token.
  const connect = async () => {
    if (stopped) return
    let ticket: string
    try {
      ticket = await getWsTicket()
    } catch {
      onStatus?.(false)
      retry()
      return
    }
    if (stopped) return
    const url = `${proto}://${location.host}/api/events?ticket=${encodeURIComponent(ticket)}`
    ws = new WebSocket(url)
    ws.onopen = () => {
      backoff = 1000
      onStatus?.(true)
    }
    ws.onmessage = (m) => {
      try {
        onEvent(JSON.parse(m.data))
      } catch {
        /* ignore malformed frames */
      }
    }
    // onclose fires after onerror too, so schedule the reconnect there only.
    ws.onclose = () => {
      onStatus?.(false)
      retry()
    }
  }
  connect()

  return {
    close() {
      stopped = true
      if (timer) clearTimeout(timer)
      ws?.close()
    },
  }
}
