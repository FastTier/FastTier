import { beforeEach, expect, it } from 'vitest'
import {
  emptyStore,
  findProfile,
  loadProfileStore,
  normalizeProfile,
  parseStore,
  PROFILE_NAME_MAX,
  PROFILE_STORAGE_KEY,
  removeProfile,
  saveProfileStore,
  serializeStore,
  setActiveProfile,
  upsertProfile,
  validateProfile,
} from './profiles'

let storage: Map<string, string>
beforeEach(() => {
  storage = new Map()
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
    },
  })
})

it('reads an empty store from missing or broken storage', () => {
  expect(parseStore(null)).toEqual(emptyStore())
  expect(parseStore('{')).toEqual(emptyStore())
  expect(parseStore('{"profiles":"nope"}')).toEqual(emptyStore())
})

it('keeps the profiles around a damaged entry', () => {
  const raw = JSON.stringify({
    schema_version: 1,
    active: 'missing',
    profiles: [
      { id: 'a', name: ' Home ', mode: 'standalone' },
      null,
      { name: '' },
      { id: 'b', name: 'Lab', mode: 'nonsense', control_url: 'https://lab.example' },
      { id: 'a', name: 'Duplicate id' },
    ],
  })
  const store = parseStore(raw)
  expect(store.profiles.map(profile => profile.name)).toEqual(['Home', 'Lab'])
  expect(store.profiles[1].mode).toBe('standalone')
  // The remembered profile is gone, so the first remaining one becomes active.
  expect(store.active).toBe('a')
})

it('trims fields and rejects non-http control urls', () => {
  const profile = normalizeProfile({ name: '  Lab  ', mode: 'managed', control_url: ' https://lab.example/ ', join_key: ' key ' })
  expect(profile).toMatchObject({ name: 'Lab', control_url: 'https://lab.example/', join_key: 'key' })
  expect(validateProfile({ ...profile, control_url: 'tcp://lab.example' })).toBe('control_url_invalid')
  expect(validateProfile({ ...profile, control_url: '' })).toBe('control_url_empty')
})

it('validates names and the platform fields', () => {
  const standalone = normalizeProfile({ name: 'Home', mode: 'standalone' })
  expect(validateProfile(standalone)).toBeNull()
  expect(validateProfile({ ...standalone, name: ' ' })).toBe('name_empty')
  expect(validateProfile({ ...standalone, name: 'x'.repeat(PROFILE_NAME_MAX + 1) })).toBe('name_too_long')
  expect(validateProfile({ ...standalone, name: 'home' }, [{ ...standalone, id: 'other' }])).toBe('name_duplicate')
  expect(validateProfile({ ...standalone, name: 'Home' }, [{ ...standalone }])).toBeNull()
})

it('adds, replaces and activates profiles', () => {
  let store = upsertProfile(emptyStore(), { name: 'Home', mode: 'standalone' }, 100)
  const home = store.profiles[0]
  expect(store.active).toBe(home.id)
  expect(home.updated_at).toBe(100)

  store = upsertProfile(store, { name: 'Lab', mode: 'managed', control_url: 'https://lab.example' }, 200)
  const lab = store.profiles[1]
  expect(store.active).toBe(home.id)

  store = upsertProfile(store, { ...home, name: 'Desk' }, 300)
  expect(store.profiles).toHaveLength(2)
  expect(findProfile(store, home.id)).toMatchObject({ name: 'Desk', updated_at: 300 })

  store = setActiveProfile(store, lab.id)
  expect(store.active).toBe(lab.id)
  expect(setActiveProfile(store, 'unknown').active).toBe(lab.id)
  expect(() => upsertProfile(store, { name: 'desk', mode: 'standalone' })).toThrow('name_duplicate')
})

it('promotes the next profile when the active one is removed', () => {
  let store = upsertProfile(emptyStore(), { name: 'Home', mode: 'standalone' })
  store = upsertProfile(store, { name: 'Lab', mode: 'standalone' })
  const first = store.profiles[0]
  const second = store.profiles[1]

  expect(removeProfile(store, first.id)).toMatchObject({ active: second.id })
  expect(removeProfile(store, second.id).profiles).toHaveLength(1)
  expect(removeProfile(store, 'unknown').profiles).toHaveLength(2)
})

it('persists and reloads through local storage', () => {
  const store = upsertProfile(emptyStore(), { name: 'Home', mode: 'standalone' })
  saveProfileStore(store)
  expect(storage.has(PROFILE_STORAGE_KEY)).toBe(true)
  expect(loadProfileStore()).toEqual(store)
  expect(parseStore(serializeStore(store))).toEqual(store)
})
