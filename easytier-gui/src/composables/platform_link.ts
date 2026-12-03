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
  /** Profile id → control URL of the link running for it. */
  running: Record<string, string>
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

export function stopPlatformLink(profileId: string): Promise<PlatformLinkStatus> {
  return invoke<PlatformLinkStatus>('stop_platform_link', { profileId })
}

/** Applies a profile; profiles run side by side, so a standalone one starts nothing. */
export async function applyProfile(profile: GuiProfile): Promise<PlatformLinkStatus | null> {
  if (profile.mode === 'standalone') {
    return null
  }
  return startPlatformLink(profile)
}

/**
 * A profile is "running" while its own link holds its platform, and "enrolled"
 * when it has a stored device but is not connected right now.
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
  const link = status.running[profile.id]
  return link && normalizeUrl(link) === normalizeUrl(enrolled.control_url) ? 'running' : 'enrolled'
}
