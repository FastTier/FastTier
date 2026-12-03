import { beforeEach, expect, it, vi } from 'vitest'
import { normalizeProfile } from './profiles'

const invoke = vi.hoisted(() => vi.fn())
vi.mock('@tauri-apps/api/core', () => ({ invoke }))

beforeEach(() => {
  invoke.mockReset()
})

it('sends the platform credentials and the profile id', async () => {
  invoke.mockResolvedValue({ running: false, control_url: null, enrolled: {} })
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
  invoke.mockResolvedValue({ running: true, control_url: 'https://lab.example', enrolled: {} })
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

it('stops the link for a standalone profile instead of starting one', async () => {
  invoke.mockResolvedValue({ running: false, control_url: null, enrolled: {} })
  const { applyProfile } = await import('./platform_link')
  await expect(applyProfile(normalizeProfile({ name: 'Home', mode: 'standalone' }))).resolves.toBeNull()
  expect(invoke).toHaveBeenCalledWith('stop_platform_link')
  expect(invoke).not.toHaveBeenCalledWith('start_platform_link', expect.anything())
})

it('reports a profile running only on its own platform', async () => {
  const { runtimeOf } = await import('./platform_link')
  const lab = normalizeProfile({ name: 'Lab', mode: 'managed', control_url: 'https://lab.example/' })
  const other = normalizeProfile({ name: 'Other', mode: 'managed', control_url: 'https://other.example' })
  const enrolled = { control_url: 'https://lab.example', device_id: 'dev', org_id: 'org', networks: 2 }
  const base = { running: false, control_url: null, enrolled: { [lab.id]: enrolled } }

  expect(runtimeOf(null, lab)).toBe('stopped')
  expect(runtimeOf({ running: false, control_url: null, enrolled: {} }, lab)).toBe('stopped')
  expect(runtimeOf(base, lab)).toBe('enrolled')
  expect(runtimeOf({ ...base, running: true, control_url: 'https://lab.example' }, lab)).toBe('running')
  // The link runs for one platform at a time, so another platform stays enrolled only.
  expect(runtimeOf({ ...base, running: true, control_url: 'https://other.example' }, lab)).toBe('enrolled')
  expect(runtimeOf({ ...base, running: true, control_url: 'https://lab.example' }, other)).toBe('stopped')
  expect(runtimeOf(base, undefined)).toBe('stopped')
})
