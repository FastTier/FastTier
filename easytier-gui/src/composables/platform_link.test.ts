import { beforeEach, expect, it, vi } from 'vitest'
import { normalizeProfile } from './profiles'

const invoke = vi.hoisted(() => vi.fn())
vi.mock('@tauri-apps/api/core', () => ({ invoke }))

beforeEach(() => {
  invoke.mockReset()
})

it('sends the platform credentials and the profile id', async () => {
  invoke.mockResolvedValue({ running: {}, enrolled: {} })
  const { startPlatformLink } = await import('./platform_link')
  const profile = normalizeProfile({ name: 'Lab', mode: 'managed', control_url: ' https://lab.example ', join_key: 'key_1', node_name: ' desk ' })
  await startPlatformLink(profile)
  expect(invoke).toHaveBeenCalledWith('start_platform_link', {
    controlUrl: 'https://lab.example',
    joinKey: 'key_1',
    nodeName: 'desk',
    profileId: profile.id,
  })
})

it('sends blank credentials as null', async () => {
  invoke.mockResolvedValue({ running: {}, enrolled: {} })
  const { startPlatformLink } = await import('./platform_link')
  const profile = normalizeProfile({ name: 'Seat', mode: 'managed', control_url: 'https://lab.example' })
  await startPlatformLink(profile)
  expect(invoke).toHaveBeenCalledWith('start_platform_link', {
    controlUrl: 'https://lab.example',
    joinKey: null,
    nodeName: null,
    profileId: profile.id,
  })
})

it('stops one profile by id', async () => {
  invoke.mockResolvedValue({ running: {}, enrolled: {} })
  const { stopPlatformLink } = await import('./platform_link')
  await stopPlatformLink('p_1')
  expect(invoke).toHaveBeenCalledWith('stop_platform_link', { profileId: 'p_1' })
})

it('starts nothing for a standalone profile', async () => {
  const { applyProfile } = await import('./platform_link')
  await expect(applyProfile(normalizeProfile({ name: 'Home', mode: 'standalone' }))).resolves.toBeNull()
  // Profiles run side by side, so a local profile never touches other links.
  expect(invoke).not.toHaveBeenCalled()
})

it('tracks each profile against its own platform', async () => {
  const { runtimeOf } = await import('./platform_link')
  const lab = normalizeProfile({ name: 'Lab', mode: 'managed', control_url: 'https://lab.example/' })
  const other = normalizeProfile({ name: 'Other', mode: 'managed', control_url: 'https://other.example' })
  const enrolled = { control_url: 'https://lab.example', device_id: 'dev', org_id: 'org', networks: 2 }
  const base = { running: {}, enrolled: { [lab.id]: enrolled } }

  expect(runtimeOf(null, lab)).toBe('stopped')
  expect(runtimeOf({ running: {}, enrolled: {} }, lab)).toBe('stopped')
  expect(runtimeOf(base, lab)).toBe('enrolled')
  expect(runtimeOf({ ...base, running: { [lab.id]: 'https://lab.example' } }, lab)).toBe('running')
  // A link for another platform does not make this profile connected.
  expect(runtimeOf({ ...base, running: { [other.id]: 'https://other.example' } }, lab)).toBe('enrolled')
  expect(runtimeOf({ ...base, running: { [lab.id]: 'https://lab.example' } }, other)).toBe('stopped')
  expect(runtimeOf(base, undefined)).toBe('stopped')
})
