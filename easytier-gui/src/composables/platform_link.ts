import type { GuiProfile } from './profiles'
import { invoke } from '@tauri-apps/api/core'

/** What the platform link persisted; never includes the device token. */
export interface EnrolledState {
  control_url: string
  device_id: string
  org_id: string
  networks: number
}

export interface PlatformLinkStatus {
  running: boolean
  control_url: string | null
  /** Enrolment per profile id, so two platforms can be kept apart. */
  enrolled: Record<string, EnrolledState>
}

export type ProfileRuntime = 'running' | 'enrolled' | 'stopped'

function normalizeUrl(url: string): string {
  return url.trim().replace(/\/+$/, '').toLowerCase()
}

export function platformLinkStatus(): Promise<PlatformLinkStatus> {
  return invoke<PlatformLinkStatus>('platform_link_status')
}

export function startPlatformLink(profile: GuiProfile): Promise<PlatformLinkStatus> {
  return invoke<PlatformLinkStatus>('start_platform_link', {
    controlUrl: profile.control_url,
    joinKey: profile.join_key || null,
    nodeName: profile.node_name || null,
    profileId: profile.id,
  })
}

export function stopPlatformLink(): Promise<PlatformLinkStatus> {
  return invoke<PlatformLinkStatus>('stop_platform_link')
}

/** Applies a profile; standalone profiles keep every platform link off. */
export async function applyProfile(profile: GuiProfile): Promise<PlatformLinkStatus | null> {
  if (profile.mode === 'standalone') {
    await stopPlatformLink()
    return null
  }
  return startPlatformLink(profile)
}

/**
 * A profile is only "running" while the link holds that profile's platform.
 * Its state file still tells us it was enrolled, which is useful after a restart.
 */
export function runtimeOf(status: PlatformLinkStatus | null, profile: GuiProfile | undefined): ProfileRuntime {
  if (!status || !profile) {
    return 'stopped'
  }
  const enrolled = status.enrolled[profile.id]
  if (!enrolled) {
    return 'stopped'
  }
  if (profile.control_url && normalizeUrl(enrolled.control_url) !== normalizeUrl(profile.control_url)) {
    return 'stopped'
  }
  if (status.running && status.control_url && normalizeUrl(status.control_url) === normalizeUrl(enrolled.control_url)) {
    return 'running'
  }
  return 'enrolled'
}
