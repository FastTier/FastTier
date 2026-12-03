/**
 * A profile is one saved way of reaching a network: a local configuration or a
 * platform enrolment.
 *
 * Profiles describe how the desktop core is started, so Android keeps its own
 * native snapshot and does not use this store.
 */
export type ProfileMode = 'standalone' | 'managed'

export const PROFILE_MODES: ProfileMode[] = ['standalone', 'managed']

export const PROFILE_STORAGE_KEY = 'gui_profiles'
export const PROFILE_NAME_MAX = 40

export interface GuiProfile {
  id: string
  name: string
  mode: ProfileMode
  /** Base URL of the FastTier platform; empty for standalone profiles. */
  control_url: string
  /** Only needed the first time a machine enrols; kept so a re-install can re-enrol. */
  join_key: string
  /** Name the platform shows for this machine. */
  node_name: string
  updated_at: number
}

export interface ProfileStore {
  schema_version: 1
  active: string | null
  profiles: GuiProfile[]
}

export type ProfileErrorCode
  = | 'name_empty'
    | 'name_too_long'
    | 'name_duplicate'
    | 'control_url_empty'
    | 'control_url_invalid'

function text(value: unknown): string {
  return typeof value === 'string' ? value.trim() : ''
}

function isMode(value: unknown): value is ProfileMode {
  return typeof value === 'string' && (PROFILE_MODES as string[]).includes(value)
}

function newId(): string {
  const random = globalThis.crypto?.randomUUID?.()
  if (random) {
    return random
  }
  return `p_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`
}

export function emptyStore(): ProfileStore {
  return { schema_version: 1, active: null, profiles: [] }
}

export function normalizeProfile(input: Partial<GuiProfile>, now = Date.now()): GuiProfile {
  return {
    id: text(input.id) || newId(),
    name: text(input.name),
    mode: isMode(input.mode) ? input.mode : 'standalone',
    control_url: text(input.control_url),
    join_key: text(input.join_key),
    node_name: text(input.node_name),
    updated_at: typeof input.updated_at === 'number' ? input.updated_at : now,
  }
}

/** Tolerant reader: a damaged entry must not hide the profiles next to it. */
export function parseStore(raw: string | null): ProfileStore {
  if (!raw) {
    return emptyStore()
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  }
  catch {
    return emptyStore()
  }
  if (!parsed || typeof parsed !== 'object') {
    return emptyStore()
  }
  const entries: unknown = (parsed as { profiles?: unknown }).profiles
  if (!Array.isArray(entries)) {
    return emptyStore()
  }
  const seen = new Set<string>()
  const profiles: GuiProfile[] = []
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') {
      continue
    }
    const profile = normalizeProfile(entry as Partial<GuiProfile>)
    if (!profile.name || seen.has(profile.id)) {
      continue
    }
    seen.add(profile.id)
    profiles.push(profile)
  }
  const wanted = text((parsed as { active?: unknown }).active)
  const active = profiles.some(profile => profile.id === wanted) ? wanted : (profiles[0]?.id ?? null)
  return { schema_version: 1, active, profiles }
}

export function serializeStore(store: ProfileStore): string {
  return JSON.stringify({ schema_version: 1, active: store.active, profiles: store.profiles })
}

export function validateProfile(profile: GuiProfile, others: GuiProfile[] = []): ProfileErrorCode | null {
  const name = profile.name.trim()
  if (!name) {
    return 'name_empty'
  }
  if (name.length > PROFILE_NAME_MAX) {
    return 'name_too_long'
  }
  if (others.some(other => other.id !== profile.id && other.name.trim().toLowerCase() === name.toLowerCase())) {
    return 'name_duplicate'
  }
  if (profile.mode === 'standalone') {
    return null
  }
  const controlUrl = profile.control_url.trim()
  if (!controlUrl) {
    return 'control_url_empty'
  }
  // The platform link accepts http(s) only, so reject anything else before it reaches Rust.
  if (!/^https?:\/\/[^/\s]+/i.test(controlUrl)) {
    return 'control_url_invalid'
  }
  return null
}

/** Adds or replaces a profile; the caller has already validated it. */
export function upsertProfile(store: ProfileStore, input: Partial<GuiProfile>, now = Date.now()): ProfileStore {
  // An edit always moves the timestamp, even when the caller spreads a stored profile.
  const profile = { ...normalizeProfile(input, now), updated_at: now }
  const error = validateProfile(profile, store.profiles)
  if (error) {
    throw new Error(error)
  }
  const exists = store.profiles.some(entry => entry.id === profile.id)
  const profiles = exists
    ? store.profiles.map(entry => (entry.id === profile.id ? profile : entry))
    : [...store.profiles, profile]
  return { schema_version: 1, active: store.active ?? profile.id, profiles }
}

export function removeProfile(store: ProfileStore, id: string): ProfileStore {
  const profiles = store.profiles.filter(profile => profile.id !== id)
  const active = store.active === id || !profiles.some(profile => profile.id === store.active)
    ? (profiles[0]?.id ?? null)
    : store.active
  return { schema_version: 1, active, profiles }
}

export function setActiveProfile(store: ProfileStore, id: string): ProfileStore {
  if (!store.profiles.some(profile => profile.id === id)) {
    return store
  }
  return { ...store, active: id }
}

export function findProfile(store: ProfileStore, id: string | null): GuiProfile | undefined {
  return store.profiles.find(profile => profile.id === id)
}

export function loadProfileStore(): ProfileStore {
  return parseStore(localStorage.getItem(PROFILE_STORAGE_KEY))
}

export function saveProfileStore(store: ProfileStore): void {
  localStorage.setItem(PROFILE_STORAGE_KEY, serializeStore(store))
}
