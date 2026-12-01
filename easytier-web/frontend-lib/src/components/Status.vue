<script setup lang="ts">
import { useTimeAgo } from '@vueuse/core'
import { NetworkInstance, type NetworkConfig, type TunnelInfo, type NodeInfo, type PeerRoutePair } from '../types/network'
import type { RemoteClient } from '../modules/api'
import { useI18n } from 'vue-i18n';
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { ipv4InetToString, ipv4ToString, ipv6ToString } from '../modules/utils';
import { latencyMs, lossRate, numericValue, peerConns, udpNatTypeName } from '../modules/statusDisplay';
import { Button, Dialog, Timeline, Card } from 'primevue';
import NetworkChart from './NetworkChart.vue';
import VpnPortalDialog from './VpnPortalDialog.vue';

const props = defineProps<{
  curNetworkInst: NetworkInstance | null,
  api: RemoteClient,
  readonly?: boolean,
}>()

const { t } = useI18n()

const peerRouteInfos = computed<PeerRoutePair[]>(() => {
  if (props.curNetworkInst) {
    const my_node_info = props.curNetworkInst.detail?.my_node_info
    return [{
      route: {
        ipv4_addr: my_node_info?.virtual_ipv4,
        hostname: my_node_info?.hostname,
        version: my_node_info?.version,
        stun_info: my_node_info?.stun_info
      },
    } as PeerRoutePair, ...(props.curNetworkInst.detail?.peer_route_pairs || [])]
  }

  return []
})

function resolveObjPath(path: string, obj: any = globalThis, separator = '.') {
  const properties = path.split(separator)
  return properties.reduce((prev, curr) => prev?.[curr], obj)
}

function statsCommon(info: any, field: string): number | undefined {
  if (!info.peer)
    return undefined

  let sum = 0
  let hasValue = false
  for (const conn of peerConns(info)) {
    const value = numericValue(resolveObjPath(field, conn))
    if (value === undefined)
      continue

    sum += value
    hasValue = true
  }
  return hasValue ? sum : undefined
}

function humanFileSize(bytes: number, si = false, dp = 1) {
  const thresh = si ? 1000 : 1024

  if (Math.abs(bytes) < thresh)
    return `${bytes} B`

  const units = si
    ? ['kB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB']
    : ['KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB', 'ZiB', 'YiB']
  let u = -1
  const r = 10 ** dp

  do {
    bytes /= thresh
    ++u
  } while (Math.round(Math.abs(bytes) * r) / r >= thresh && u < units.length - 1)

  return `${bytes.toFixed(dp)} ${units[u]}`
}

function txBytes(info: PeerRoutePair) {
  const tx = statsCommon(info, 'stats.tx_bytes')
  return tx ? humanFileSize(tx) : ''
}

function rxBytes(info: PeerRoutePair) {
  const rx = statsCommon(info, 'stats.rx_bytes')
  return rx ? humanFileSize(rx) : ''
}

function version(info: PeerRoutePair) {
  return info.route.version === '' ? 'unknown' : info.route.version
}

function ipFormat(info: PeerRoutePair) {
  const ip = info.route.ipv4_addr
  if (typeof ip === 'string')
    return ip
  return ip ? ipv4InetToString(ip) : ''
}

function oneTunnelProto(tunnel?: TunnelInfo): string {
  if (!tunnel)
    return ''

  const local_addr = tunnel.local_addr
  let isIPv6 = false;
  if (local_addr?.url) {
    try {
      const urlObj = new URL(local_addr.url, 'http://dummy');
      // IPv6 addresses in URLs are enclosed in brackets and contain ':'
      isIPv6 = /^\[.*:.*\]$/.test(urlObj.hostname);
    } catch (e) {
      // fallback to original check if URL parsing fails
      isIPv6 = local_addr.url.indexOf('[') >= 0;
    }
  }
  if (isIPv6)
    return `${tunnel.tunnel_type}6`
  else
    return tunnel.tunnel_type
}

function tunnelProto(info: PeerRoutePair) {
  return [...new Set(peerConns(info).map(c => oneTunnelProto(c.tunnel)))].join(',')
}

const myNodeInfo = computed(() => {
  if (!props.curNetworkInst)
    return {} as NodeInfo

  return props.curNetworkInst.detail?.my_node_info
})

interface DetailRow {
  key: string
  label: string
  values: string[]
}

const detailRows = computed<DetailRow[]>(() => {
  const info = props.curNetworkInst?.detail?.my_node_info
  if (!info)
    return []

  const rows: DetailRow[] = []
  const add = (key: string, label: string, values: Array<string | undefined | false>) => {
    const list = values.filter((value): value is string => !!value)
    if (list.length)
      rows.push({ key, label, values: list })
  }

  add('peer_id', t('status.peer_id'), [String(info.peer_id)])
  add('tun', t('status.tun_device'), [props.curNetworkInst?.detail?.dev_name])
  add('virtual_ipv4', t('virtual_ipv4'), [heroIp.value.address !== '' && `${heroIp.value.address}${heroIp.value.prefix ? `/${heroIp.value.prefix}` : ''}`])
  add('public_ipv4', t('status.public_ipv4'), [info.ips?.public_ipv4 && ipv4ToString(info.ips.public_ipv4)])
  add('public_ipv6', t('status.public_ipv6'), [info.ips?.public_ipv6 && ipv6ToString(info.ips.public_ipv6)])
  add('nat', t('nat_type'), [udpNatTypeName(info.stun_info)])
  add('local_ipv4', t('status.local_ipv4'), (info.ips?.interface_ipv4s ?? []).map(ip => ipv4ToString(ip)))
  add('local_ipv6', t('status.local_ipv6'), (info.ips?.interface_ipv6s ?? []).map(ip => ipv6ToString(ip)))
  add('listeners', t('status.listeners'), (info.listeners ?? []).map(listener => listener.url))
  return rows
})

const heroIp = computed(() => {
  const raw = ipv4InetToString(props.curNetworkInst?.detail?.my_node_info?.virtual_ipv4)
  if (raw === 'undefined' || raw === '')
    return { address: '', prefix: '' }
  const [address, prefix] = raw.split('/')
  return { address, prefix: prefix ?? '' }
})

const isRunning = computed(() => props.curNetworkInst?.running ?? false)

const otherPeers = computed(() => peerRouteInfos.value.slice(1))
const directCount = computed(() => otherPeers.value.filter(info => info.route?.cost === 1).length)
const relayCount = computed(() => otherPeers.value.filter(info => (info.route?.cost ?? 0) > 1).length)

const avgLatency = computed(() => {
  const values = otherPeers.value
    .map(info => numericValue(latencyMs(info).replace('ms', '')))
    .filter((value): value is number => value !== undefined)
  if (!values.length)
    return ''
  return `${Math.round(values.reduce((sum, value) => sum + value, 0) / values.length)} ms`
})

function latencyLevel(info: PeerRoutePair): 'good' | 'fair' | 'poor' | '' {
  const value = numericValue(latencyMs(info).replace('ms', ''))
  if (value === undefined)
    return ''
  return value < 60 ? 'good' : value < 150 ? 'fair' : 'poor'
}

function pathKind(info: PeerRoutePair): 'local' | 'direct' | 'relay' {
  const cost = info.route?.cost
  if (!cost)
    return 'local'
  return cost === 1 ? 'direct' : 'relay'
}

function pathLabel(info: PeerRoutePair): string {
  const kind = pathKind(info)
  if (kind === 'local')
    return t('status.local')
  return kind === 'direct' ? 'P2P' : `${t('status.relay')} ×${(info.route.cost ?? 1) - 1}`
}

function nodeMeta(info: PeerRoutePair): string {
  const parts = [ipFormat(info).split('/')[0], version(info) === 'unknown' ? '' : version(info)]
  return parts.filter(Boolean).join(' · ')
}

const copiedKey = ref('')
let copiedTimer: ReturnType<typeof setTimeout> | undefined
async function copyText(key: string, text: string) {
  try {
    await navigator.clipboard.writeText(text)
    copiedKey.value = key
    clearTimeout(copiedTimer)
    copiedTimer = setTimeout(() => { copiedKey.value = '' }, 1500)
  }
  catch (error) {
    console.error('Failed to copy', error)
  }
}
onUnmounted(() => clearTimeout(copiedTimer))


function globalSumCommon(field: string) {
  let sum = 0
  if (!peerRouteInfos.value)
    return sum

  for (const info of peerRouteInfos.value) {
    const tx = statsCommon(info, field)
    if (tx)
      sum += tx
  }
  return sum
}

function txGlobalSum() {
  return globalSumCommon('stats.tx_bytes')
}

function rxGlobalSum() {
  return globalSumCommon('stats.rx_bytes')
}

function natType(info: PeerRoutePair): string {
  return udpNatTypeName(info.route?.stun_info)
}

function isPublicServerRoute(info: PeerRoutePair): boolean {
  return info.route?.feature_flag?.is_public_server ?? false
}

function shouldAvoidRelayData(info: PeerRoutePair): boolean {
  return info.route?.feature_flag?.avoid_relay_data ?? false
}

// calculate tx/rx rate every 2 seconds
let rateIntervalId = 0
const rateInterval = 2000
let prevTxSum = 0
let prevRxSum = 0
const txRate = ref('0')
const rxRate = ref('0')

// 控制节点详细信息chips的显示/隐藏
const showNodeDetails = ref(false)

onMounted(() => {
  // Baseline the counters so the first sample is a delta, not the lifetime total.
  prevTxSum = txGlobalSum()
  prevRxSum = rxGlobalSum()
  rateIntervalId = window.setInterval(() => {
    const curTxSum = txGlobalSum()
    txRate.value = humanFileSize((curTxSum - prevTxSum) / (rateInterval / 1000))
    prevTxSum = curTxSum

    const curRxSum = rxGlobalSum()
    rxRate.value = humanFileSize((curRxSum - prevRxSum) / (rateInterval / 1000))
    prevRxSum = curRxSum
  }, rateInterval)
})

onUnmounted(() => {
  clearInterval(rateIntervalId)
})

const dialogVisible = ref(false)
const dialogContent = ref<any>('')
const dialogHeader = ref('event_log')
const vpnPortalVisible = ref(false)
const networkConfig = ref<NetworkConfig>()
const vpnPortalEnabled = computed(() => props.curNetworkInst?.running
  && networkConfig.value?.vpn_portal_config !== undefined
  && networkConfig.value.vpn_portal_config.enabled !== false)

watch(() => props.curNetworkInst?.instance_id, async (instanceId, _, onCleanup) => {
  let active = true
  vpnPortalVisible.value = false
  networkConfig.value = undefined
  if (!instanceId) return
  let refreshTimer: ReturnType<typeof setTimeout> | undefined
  onCleanup(() => {
    active = false
    clearTimeout(refreshTimer)
  })
  const refresh = async () => {
    try {
      const config = await props.api.get_network_config(instanceId)
      if (active) networkConfig.value = config
    } catch (error) {
      console.error('Failed to load WireGuard settings', error)
    } finally {
      if (active) refreshTimer = setTimeout(refresh, 10_000)
    }
  }
  await refresh()
}, { immediate: true })

function showEventLogs() {
  const detail = props.curNetworkInst?.detail
  if (!detail)
    return

  dialogContent.value = detail.events?.map((event: string) => JSON.parse(event)) ?? []
  dialogHeader.value = 'event_log'
  dialogVisible.value = true
}
</script>

<template>
  <div class="frontend-lib ft-status">
    <Dialog v-model:visible="dialogVisible" modal :header="t(dialogHeader)" class="w-full h-auto max-h-full"
      :baseZIndex="2000">
      <Timeline :value="dialogContent">
        <template #opposite="slotProps">
          <small class="text-surface-500 dark:text-surface-400">{{ useTimeAgo(Date.parse(slotProps.item.time))
          }}</small>
        </template>
        <template #content="slotProps">
          <HumanEvent :event="slotProps.item.event" />
        </template>
      </Timeline>
    </Dialog>

    <VpnPortalDialog v-if="vpnPortalVisible && curNetworkInst && vpnPortalEnabled" :key="curNetworkInst.instance_id"
      :instance="curNetworkInst" :api="api" :readonly="readonly" @close="vpnPortalVisible = false" />

    <Card v-if="curNetworkInst?.error_msg">
      <template #title>
        Run Network Error
      </template>
      <template #content>
        <div class="flex flex-col gap-y-5">
          <div class="text-red-500">
            {{ curNetworkInst.error_msg }}
          </div>
        </div>
      </template>
    </Card>

    <template v-else>
      <section class="ft-hero" :class="{ 'is-running': isRunning }">
        <div class="ft-hero-main">
          <span class="ft-pulse" aria-hidden="true"></span>
          <div class="ft-hero-text">
            <div class="ft-eyebrow">
              <span>{{ isRunning ? t('status.connected') : t('network_stopped') }}</span>
              <span v-if="myNodeInfo?.hostname" class="ft-eyebrow-host">{{ myNodeInfo.hostname }}</span>
            </div>
            <div class="ft-hero-ip">
              <template v-if="heroIp.address">
                <span class="ft-mono">{{ heroIp.address }}</span><span v-if="heroIp.prefix" class="ft-hero-prefix">/{{ heroIp.prefix }}</span>
                <button type="button" class="ft-icon-btn" :aria-label="t('status.copy')"
                  @click="copyText('hero', heroIp.address)">
                  <i :class="copiedKey === 'hero' ? 'pi pi-check' : 'pi pi-copy'" aria-hidden="true"></i>
                </button>
              </template>
              <span v-else class="ft-muted">—</span>
            </div>
            <div class="ft-hero-sub">{{ t('virtual_ipv4') }}</div>
          </div>
        </div>
        <div class="ft-hero-actions">
          <Button v-if="vpnPortalEnabled" severity="secondary" outlined size="small" icon="pi pi-mobile"
            :label="t('vpn_portal_devices')" @click="vpnPortalVisible = true" />
          <Button severity="secondary" outlined size="small" icon="pi pi-history" :label="t('show_event_log')"
            @click="showEventLogs" />
        </div>
      </section>

      <section class="ft-stats" :aria-label="t('my_node_info')">
        <div class="ft-stat">
          <div class="ft-stat-label">{{ t('status.nodes') }}</div>
          <div class="ft-stat-value">{{ otherPeers.length }}</div>
          <div class="ft-stat-note">
            {{ t('status.direct_nodes', { count: directCount }) }}<template v-if="relayCount"> · {{ t('status.relayed_nodes', { count: relayCount }) }}</template>
          </div>
        </div>
        <div class="ft-stat">
          <div class="ft-stat-label">{{ t('status.avg_latency') }}</div>
          <div class="ft-stat-value">{{ avgLatency || '—' }}</div>
          <div class="ft-stat-note">{{ t('latency') }}</div>
        </div>
        <div class="ft-stat">
          <div class="ft-stat-label">{{ t('status.sent') }}</div>
          <div class="ft-stat-value">{{ humanFileSize(txGlobalSum()) }}</div>
          <div class="ft-stat-note">{{ txRate }}/s</div>
        </div>
        <div class="ft-stat">
          <div class="ft-stat-label">{{ t('status.received') }}</div>
          <div class="ft-stat-value">{{ humanFileSize(rxGlobalSum()) }}</div>
          <div class="ft-stat-note">{{ rxRate }}/s</div>
        </div>
      </section>

      <section class="ft-panel">
        <header class="ft-panel-head">
          <h3>{{ t('status.live_traffic') }}</h3>
          <div class="ft-legend">
            <span class="ft-legend-item"><i class="ft-dot ft-dot-up" aria-hidden="true"></i>{{ t('upload') }}</span>
            <span class="ft-legend-item"><i class="ft-dot ft-dot-down" aria-hidden="true"></i>{{ t('download') }}</span>
          </div>
        </header>
        <div class="ft-panel-body">
          <NetworkChart :upload-rate="txRate" :download-rate="rxRate" />
        </div>
      </section>

      <section class="ft-panel">
        <header class="ft-panel-head">
          <h3>{{ t('status.node_details') }}</h3>
          <Button text size="small" severity="secondary" :icon="showNodeDetails ? 'pi pi-chevron-up' : 'pi pi-chevron-down'"
            :label="showNodeDetails ? t('hide_node_details') : t('show_node_details')"
            :aria-expanded="showNodeDetails" @click="showNodeDetails = !showNodeDetails" />
        </header>
        <dl v-show="showNodeDetails" class="ft-kv">
          <div v-for="row in detailRows" :key="row.key" class="ft-kv-row">
            <dt>{{ row.label }}</dt>
            <dd>
              <span v-for="value in row.values" :key="value" class="ft-kv-value ft-mono">{{ value }}</span>
            </dd>
          </div>
        </dl>
      </section>

      <section class="ft-panel">
        <header class="ft-panel-head">
          <h3>{{ t('peer_info') }}</h3>
          <span class="ft-count">{{ otherPeers.length }}</span>
        </header>
        <div class="ft-table-wrap">
          <table class="ft-table">
            <thead>
              <tr>
                <th scope="col">{{ t('hostname') }}</th>
                <th scope="col">{{ t('route_cost') }}</th>
                <th scope="col">{{ t('latency') }}</th>
                <th scope="col">{{ t('loss_rate') }}</th>
                <th scope="col">{{ t('status.traffic') }}</th>
                <th scope="col">{{ t('nat_type') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(info, i) in peerRouteInfos" :key="info.route?.peer_id ?? i" :class="{ 'is-self': i === 0 }">
                <td :data-label="t('hostname')">
                  <div class="ft-node">
                    <span class="ft-node-name" v-tooltip="info.route.hostname">{{ info.route.hostname || '—' }}</span>
                    <span v-if="i === 0" class="ft-pill ft-pill-brand">{{ t('status.this_device') }}</span>
                    <span v-if="isPublicServerRoute(info)" class="ft-pill ft-pill-info">{{ t('status.server') }}</span>
                    <span v-if="shouldAvoidRelayData(info)" class="ft-pill ft-pill-warn">{{ t('status.relay') }}</span>
                  </div>
                  <div class="ft-sub ft-mono">{{ nodeMeta(info) || '—' }}</div>
                </td>
                <td :data-label="t('route_cost')">
                  <span class="ft-pill" :class="`ft-pill-${pathKind(info) === 'direct' ? 'ok' : pathKind(info) === 'relay' ? 'warn' : 'neutral'}`">{{ pathLabel(info) }}</span>
                  <div v-if="tunnelProto(info)" class="ft-sub">{{ tunnelProto(info) }}</div>
                </td>
                <td :data-label="t('latency')">
                  <span v-if="latencyMs(info)" class="ft-latency" :class="`is-${latencyLevel(info)}`">{{ latencyMs(info) }}</span>
                  <span v-else class="ft-muted">—</span>
                </td>
                <td :data-label="t('loss_rate')">
                  <span v-if="lossRate(info)">{{ lossRate(info) }}</span>
                  <span v-else class="ft-muted">—</span>
                </td>
                <td :data-label="t('status.traffic')">
                  <template v-if="txBytes(info) || rxBytes(info)">
                    <div class="ft-traffic"><i class="pi pi-arrow-up ft-up" aria-hidden="true"></i>{{ txBytes(info) || '0 B' }}</div>
                    <div class="ft-traffic"><i class="pi pi-arrow-down ft-down" aria-hidden="true"></i>{{ rxBytes(info) || '0 B' }}</div>
                  </template>
                  <span v-else class="ft-muted">—</span>
                </td>
                <td :data-label="t('nat_type')">
                  <span v-if="natType(info)">{{ natType(info) }}</span>
                  <span v-else class="ft-muted">—</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </template>
  </div>
</template>

<style lang="postcss" scoped>
.ft-status {
  --ft-ok: var(--p-green-700);
  --ft-warn: var(--p-amber-700);
  --ft-danger: var(--p-red-600);
  --ft-info: var(--p-sky-700);
  --ft-line: var(--p-content-border-color, #e1e4ee);
  --ft-muted: var(--p-text-muted-color, #6a7389);
  --ft-panel: var(--p-content-background, #fff);
  display: flex;
  flex-direction: column;
  gap: 16px;
  font-size: 14px;
  line-height: 1.5;
}

:global(html.app-dark .ft-status) {
  --ft-ok: var(--p-green-300);
  --ft-warn: var(--p-amber-300);
  --ft-danger: var(--p-red-300);
  --ft-info: var(--p-sky-300);
}

.ft-mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-variant-numeric: tabular-nums;
}

.ft-muted {
  color: var(--ft-muted);
}

/* Hero */
.ft-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 16px;
  padding: 20px 24px;
  border: 1px solid var(--ft-line);
  border-radius: 16px;
  background:
    radial-gradient(120% 140% at 0% 0%, color-mix(in srgb, var(--p-primary-color) 14%, transparent), transparent 60%),
    var(--ft-panel);
}

.ft-hero-main {
  display: flex;
  align-items: center;
  gap: 16px;
  min-width: 0;
}

.ft-pulse {
  position: relative;
  flex: none;
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: var(--p-surface-400);
}

.is-running .ft-pulse {
  background: var(--p-green-500);
  box-shadow: 0 0 0 4px color-mix(in srgb, var(--p-green-500) 22%, transparent);
}

@media (prefers-reduced-motion: no-preference) {
  .is-running .ft-pulse::after {
    content: '';
    position: absolute;
    inset: 0;
    border-radius: 50%;
    border: 2px solid var(--p-green-500);
    animation: ft-ping 2.2s ease-out infinite;
  }
}

@keyframes ft-ping {
  from { transform: scale(1); opacity: .7; }
  to { transform: scale(2.6); opacity: 0; }
}

.ft-hero-text {
  min-width: 0;
}

.ft-eyebrow {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 10px;
  color: var(--ft-muted);
  font-size: 12px;
  font-weight: 600;
  letter-spacing: .04em;
  text-transform: uppercase;
}

.ft-eyebrow-host {
  font-weight: 500;
  letter-spacing: 0;
  text-transform: none;
}

.ft-hero-ip {
  display: flex;
  align-items: baseline;
  gap: 2px;
  margin-top: 2px;
  font-size: 30px;
  font-weight: 650;
  line-height: 1.2;
  letter-spacing: -.02em;
  overflow-wrap: anywhere;
}

.ft-hero-prefix {
  color: var(--ft-muted);
  font-size: 18px;
  font-weight: 500;
}

.ft-hero-sub {
  color: var(--ft-muted);
  font-size: 12px;
}

.ft-hero-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.ft-icon-btn {
  align-self: center;
  margin-left: 8px;
  width: 28px;
  height: 28px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--ft-muted);
  font-size: 13px;
  cursor: pointer;
}

.ft-icon-btn:hover {
  background: var(--p-content-hover-background);
  color: var(--p-text-color);
}

.ft-icon-btn:focus-visible {
  outline: 2px solid var(--p-primary-color);
  outline-offset: 2px;
}

/* Stat tiles */
.ft-stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.ft-stat {
  min-width: 0;
  padding: 14px 16px;
  border: 1px solid var(--ft-line);
  border-radius: 12px;
  background: var(--ft-panel);
}

.ft-stat-label {
  color: var(--ft-muted);
  font-size: 12px;
  font-weight: 500;
}

.ft-stat-value {
  margin-top: 4px;
  font-size: 22px;
  font-weight: 650;
  line-height: 1.25;
  letter-spacing: -.02em;
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}

.ft-stat-note {
  margin-top: 2px;
  color: var(--ft-muted);
  font-size: 12px;
}

/* Panels */
.ft-panel {
  border: 1px solid var(--ft-line);
  border-radius: 12px;
  background: var(--ft-panel);
  overflow: hidden;
}

.ft-panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 52px;
  padding: 8px 16px 8px 20px;
}

.ft-panel-head h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
}

.ft-panel-body {
  padding: 0 20px 16px;
}

.ft-count {
  min-width: 24px;
  padding: 1px 8px;
  border-radius: 999px;
  background: var(--p-highlight-background);
  color: var(--p-highlight-color);
  font-size: 12px;
  font-weight: 600;
  text-align: center;
}

.ft-legend {
  display: flex;
  gap: 14px;
  color: var(--ft-muted);
  font-size: 12px;
}

.ft-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.ft-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}

.ft-dot-up {
  background: var(--p-primary-color);
}

.ft-dot-down {
  background: var(--p-cyan-500);
}

/* Key / value details */
.ft-kv {
  margin: 0;
  padding: 0 20px 8px;
  border-top: 1px solid var(--ft-line);
}

.ft-kv-row {
  display: grid;
  grid-template-columns: 148px minmax(0, 1fr);
  gap: 12px;
  padding: 10px 0;
  border-bottom: 1px solid var(--ft-line);
}

.ft-kv-row:last-child {
  border-bottom: 0;
}

.ft-kv dt {
  color: var(--ft-muted);
  font-size: 13px;
}

.ft-kv dd {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  min-width: 0;
}

.ft-kv-value {
  font-size: 13px;
  overflow-wrap: anywhere;
}

/* Peer table */
.ft-table-wrap {
  overflow-x: auto;
  border-top: 1px solid var(--ft-line);
}

.ft-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.ft-table th {
  padding: 10px 16px;
  background: var(--p-surface-50);
  color: var(--ft-muted);
  font-size: 12px;
  font-weight: 500;
  text-align: left;
  white-space: nowrap;
}

:global(html.app-dark .ft-table th) {
  background: var(--p-surface-800);
}

.ft-table td {
  padding: 12px 16px;
  border-top: 1px solid var(--ft-line);
  vertical-align: top;
}

.ft-table tbody tr:first-child td {
  border-top: 0;
}

.ft-table tbody tr:hover td {
  background: var(--p-content-hover-background);
}

.ft-table tr.is-self td {
  background: color-mix(in srgb, var(--p-primary-color) 5%, transparent);
}

.ft-node {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.ft-node-name {
  font-weight: 600;
  overflow-wrap: anywhere;
}

.ft-sub {
  margin-top: 2px;
  color: var(--ft-muted);
  font-size: 12px;
}

.ft-pill {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 999px;
  background: var(--p-surface-100);
  color: var(--p-text-muted-color);
  font-size: 11px;
  font-weight: 600;
  line-height: 1.6;
  white-space: nowrap;
}

:global(html.app-dark .ft-pill) {
  background: var(--p-surface-800);
}

.ft-pill-ok { background: color-mix(in srgb, var(--p-green-500) 16%, transparent); color: var(--ft-ok); }
.ft-pill-warn { background: color-mix(in srgb, var(--p-amber-500) 18%, transparent); color: var(--ft-warn); }
.ft-pill-info { background: color-mix(in srgb, var(--p-sky-500) 16%, transparent); color: var(--ft-info); }
.ft-pill-brand { background: var(--p-highlight-background); color: var(--p-highlight-color); }

.ft-latency {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-variant-numeric: tabular-nums;
}

.ft-latency::before {
  content: '';
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--p-surface-400);
}

.ft-latency.is-good::before { background: var(--p-green-500); }
.ft-latency.is-fair::before { background: var(--p-amber-500); }
.ft-latency.is-poor::before { background: var(--p-red-500); }

.ft-traffic {
  display: flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.ft-traffic .pi {
  font-size: 10px;
}

.ft-up { color: var(--p-primary-color); }
.ft-down { color: var(--p-cyan-600); }

:global(html.app-dark .ft-down) { color: var(--p-cyan-400); }

.p-timeline :deep(.p-timeline-event-opposite) {
  flex: none;
}

@media (max-width: 860px) {
  .ft-stats {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .ft-status {
    gap: 12px;
  }

  .ft-hero {
    padding: 16px;
  }

  .ft-hero-ip {
    font-size: 26px;
  }

  .ft-hero-actions {
    width: 100%;
  }

  .ft-hero-actions > * {
    flex: 1;
  }

  .ft-kv-row {
    grid-template-columns: 1fr;
    gap: 2px;
  }

  /* Rows become cards so no horizontal scrolling is needed on phones. */
  .ft-table thead {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
  }

  .ft-table,
  .ft-table tbody,
  .ft-table tr {
    display: block;
  }

  .ft-table tr {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px 12px;
    padding: 14px 16px;
    border-top: 1px solid var(--ft-line);
  }

  .ft-table tbody tr:first-child {
    border-top: 0;
  }

  .ft-table td,
  .ft-table tbody tr:first-child td {
    display: block;
    padding: 0;
    border: 0;
    background: transparent !important;
  }

  .ft-table td:first-child {
    grid-column: 1 / -1;
  }

  .ft-table td:not(:first-child)::before {
    content: attr(data-label);
    display: block;
    margin-bottom: 2px;
    color: var(--ft-muted);
    font-size: 11px;
  }
}
</style>
