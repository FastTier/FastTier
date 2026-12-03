<script setup lang="ts">
import type { PlatformLinkStatus } from '~/composables/platform_link'
import type { GuiProfile, ProfileErrorCode, ProfileStore } from '~/composables/profiles'
import { useConfirm, useToast } from 'primevue'
import { applyProfile, platformLinkStatus, runtimeOf, stopPlatformLink } from '~/composables/platform_link'
import {
  findProfile,
  loadProfileStore,
  normalizeProfile,
  PROFILE_NAME_MAX,
  removeProfile,
  saveProfileStore,
  setActiveProfile,
  upsertProfile,
  validateProfile,
} from '~/composables/profiles'

/**
 * The platform link needs this process to own the instance manager, which only
 * Normal mode does; in service and remote mode the core runs elsewhere.
 */
const props = defineProps<{ managedDisabled?: boolean }>()

const visible = defineModel<boolean>({ required: true })

const { t } = useI18n()
const toast = useToast()
const confirm = useConfirm()

const store = ref<ProfileStore>(loadProfileStore())
const linkStatus = ref<PlatformLinkStatus | null>(null)
const draft = ref<GuiProfile | null>(null)
const formError = ref<ProfileErrorCode | null>(null)
const busyId = ref('')

const modeOptions = computed(() => [
  { label: t('profile.mode.standalone'), value: 'standalone' },
  { label: t('profile.mode.managed'), value: 'managed' },
])

const activeProfile = computed(() => findProfile(store.value, store.value.active))

/** The enrolment that belongs to the active profile, if it ever enrolled. */
const activeEnrolment = computed(() => {
  const active = activeProfile.value
  return active ? linkStatus.value?.enrolled[active.id] ?? null : null
})

const activeRunning = computed(() => !!activeProfile.value && runtimeOf(linkStatus.value, activeProfile.value) === 'running')

function runtimeFor(profile: GuiProfile) {
  if (profile.mode === 'standalone' || profile.id !== store.value.active) {
    return null
  }
  return runtimeOf(linkStatus.value, profile)
}

/** Only the active profile can hold the link, and only while it reports running. */
function isRunning(profile: GuiProfile) {
  return profile.id === store.value.active && runtimeOf(linkStatus.value, profile) === 'running'
}

function severityFor(runtime: 'running' | 'enrolled' | 'stopped' | null) {
  if (runtime === 'running') {
    return 'success'
  }
  if (runtime === 'enrolled') {
    return 'warn'
  }
  return 'secondary'
}

function startCreate() {
  formError.value = null
  draft.value = normalizeProfile({ name: '', mode: 'standalone' })
}

function startEdit(profile: GuiProfile) {
  formError.value = null
  draft.value = { ...profile }
}

function saveDraft() {
  if (!draft.value) {
    return
  }
  const error = validateProfile(draft.value, store.value.profiles)
  if (error) {
    formError.value = error
    return
  }
  store.value = upsertProfile(store.value, draft.value)
  saveProfileStore(store.value)
  draft.value = null
  formError.value = null
}

async function refreshStatus() {
  try {
    linkStatus.value = await platformLinkStatus()
  }
  catch {
    // The dialog stays usable when the command is unavailable (for example in a browser build).
    linkStatus.value = null
  }
}

async function activate(profile: GuiProfile) {
  if (profile.mode === 'managed' && props.managedDisabled) {
    toast.add({ severity: 'warn', summary: t('profile.title'), detail: t('profile.managed_unavailable'), life: 8000 })
    return
  }
  busyId.value = profile.id
  const previous = activeProfile.value
  try {
    store.value = setActiveProfile(store.value, profile.id)
    saveProfileStore(store.value)
    const status = await applyProfile(profile)
    linkStatus.value = status ?? await platformLinkStatus()
    toast.add({ severity: 'success', summary: t('web.common.success'), detail: t('profile.activated', { name: profile.name }), life: 3000 })
  }
  catch (error: any) {
    store.value = previous
      ? setActiveProfile(store.value, previous.id)
      : { ...store.value, active: null }
    saveProfileStore(store.value)
    toast.add({ severity: 'error', summary: t('error'), detail: String(error), life: 10000 })
  }
  finally {
    busyId.value = ''
  }
}

async function deactivate() {
  busyId.value = store.value.active ?? ''
  try {
    linkStatus.value = await stopPlatformLink()
    toast.add({ severity: 'success', summary: t('web.common.success'), detail: t('profile.deactivated'), life: 3000 })
  }
  catch (error: any) {
    toast.add({ severity: 'error', summary: t('error'), detail: String(error), life: 10000 })
  }
  finally {
    busyId.value = ''
  }
}

function remove(profile: GuiProfile) {
  confirm.require({
    message: t('profile.delete_confirm', { name: profile.name }),
    header: t('profile.delete'),
    icon: 'pi pi-exclamation-triangle',
    rejectProps: {
      label: t('web.common.cancel'),
      severity: 'secondary',
      outlined: true,
    },
    acceptProps: {
      label: t('profile.delete'),
      severity: 'danger',
    },
    accept: async () => {
      const wasActive = store.value.active === profile.id
      store.value = removeProfile(store.value, profile.id)
      saveProfileStore(store.value)
      if (wasActive && profile.mode !== 'standalone') {
        try {
          linkStatus.value = await stopPlatformLink()
        }
        catch {
          // The profile is gone even if stopping the link fails; the status row explains it.
        }
      }
      toast.add({ severity: 'success', summary: t('web.common.success'), detail: t('profile.deleted', { name: profile.name }), life: 3000 })
    },
  })
}

let timer: ReturnType<typeof setInterval> | undefined

watch(visible, async (open) => {
  if (!open) {
    draft.value = null
    formError.value = null
    return
  }
  store.value = loadProfileStore()
  await refreshStatus()
})

onMounted(() => {
  timer = setInterval(() => {
    if (visible.value) {
      refreshStatus()
    }
  }, 3000)
})

onUnmounted(() => {
  if (timer) {
    clearInterval(timer)
  }
})
</script>

<template>
  <Dialog
    v-model:visible="visible" modal :header="t('profile.title')" :style="{ width: 'min(96vw, 46rem)' }"
    data-testid="profile-dialog"
  >
    <div class="profile-body">
      <div class="profile-toolbar">
        <Button
          :label="t('profile.new')" icon="pi pi-plus" size="small" data-testid="profile-create"
          :disabled="!!draft" @click="startCreate"
        />
      </div>

      <Message v-if="managedDisabled" severity="warn" :closable="false" data-testid="profile-managed-unavailable">
        {{ t('profile.managed_unavailable') }}
      </Message>

      <ul v-if="store.profiles.length" class="profile-list">
        <li
          v-for="profile in store.profiles" :key="profile.id" class="profile-row" data-testid="profile-row"
          :class="{ 'profile-row-active': profile.id === store.active }"
        >
          <div class="profile-head">
            <span class="profile-name" data-testid="profile-name">{{ profile.name }}</span>
            <Tag :value="t(`profile.mode.${profile.mode}`)" severity="secondary" data-testid="profile-mode" />
            <Tag v-if="profile.id === store.active" :value="t('profile.active')" severity="success" />
            <Tag
              v-if="runtimeFor(profile)" :value="t(`profile.runtime.${runtimeFor(profile)}`)"
              :severity="severityFor(runtimeFor(profile))" data-testid="profile-runtime"
            />
          </div>
          <div v-if="profile.mode !== 'standalone'" class="profile-meta">
            <span>{{ profile.control_url }}</span>
          </div>
          <div class="profile-actions">
            <Button
              v-if="profile.mode === 'managed' && isRunning(profile)"
              :label="t('profile.deactivate')" icon="pi pi-stop" size="small" text data-testid="profile-stop"
              :loading="busyId === profile.id" @click="deactivate"
            />
            <Button
              v-else-if="profile.mode === 'managed'" :label="t('profile.connect')" icon="pi pi-play" size="small"
              text data-testid="profile-activate" :loading="busyId === profile.id"
              :disabled="managedDisabled" @click="activate(profile)"
            />
            <Button
              v-else-if="profile.id !== store.active" :label="t('profile.activate')" icon="pi pi-play" size="small"
              text data-testid="profile-activate" :loading="busyId === profile.id" @click="activate(profile)"
            />
            <Button
              icon="pi pi-pencil" size="small" text :aria-label="t('profile.edit')" data-testid="profile-edit"
              :disabled="!!draft" @click="startEdit(profile)"
            />
            <Button
              icon="pi pi-trash" size="small" text severity="danger" :aria-label="t('profile.delete')"
              data-testid="profile-delete" :disabled="!!draft" @click="remove(profile)"
            />
          </div>
        </li>
      </ul>
      <p v-else class="profile-empty" data-testid="profile-empty">
        {{ t('profile.empty') }}
      </p>

      <form v-if="draft" class="profile-form" data-testid="profile-form" @submit.prevent="saveDraft">
        <div class="profile-field">
          <label for="profile-name">{{ t('profile.name') }}</label>
          <InputText
            id="profile-name" v-model="draft.name" :maxlength="PROFILE_NAME_MAX" autofocus
            data-testid="profile-name-input"
          />
        </div>

        <div class="profile-field">
          <label for="profile-mode">{{ t('profile.mode_label') }}</label>
          <Select
            id="profile-mode" v-model="draft.mode" :options="modeOptions" option-label="label"
            option-value="value" data-testid="profile-mode-select"
          />
        </div>

        <template v-if="draft.mode !== 'standalone'">
          <div class="profile-field">
            <label for="profile-control-url">{{ t('profile.control_url') }}</label>
            <InputText
              id="profile-control-url" v-model="draft.control_url"
              :placeholder="t('profile.control_url_placeholder')" data-testid="profile-control-url-input"
            />
            <small class="profile-hint">{{ t('profile.control_url_hint') }}</small>
          </div>
          <div class="profile-field">
            <label for="profile-join-key">{{ t('profile.join_key') }}</label>
            <InputText
              id="profile-join-key" v-model="draft.join_key" :placeholder="t('profile.join_key_placeholder')"
              data-testid="profile-join-key-input"
            />
            <small class="profile-hint">{{ t('profile.join_key_hint') }}</small>
          </div>
          <div class="profile-field">
            <label for="profile-node-name">{{ t('profile.node_name') }}</label>
            <InputText
              id="profile-node-name" v-model="draft.node_name"
              :placeholder="t('profile.node_name_placeholder')" data-testid="profile-node-name-input"
            />
          </div>
        </template>

        <small class="profile-hint">{{ t(`profile.mode_hint.${draft.mode}`) }}</small>

        <Message v-if="formError" severity="error" :closable="false" data-testid="profile-form-error">
          {{ t(`profile.error.${formError}`) }}
        </Message>

        <div class="profile-form-actions">
          <Button :label="t('web.common.cancel')" icon="pi pi-times" text @click="draft = null" />
          <Button :label="t('profile.save')" icon="pi pi-save" type="submit" data-testid="profile-save" />
        </div>
      </form>

      <div v-if="activeEnrolment" class="profile-link" data-testid="profile-link-status">
        <div class="profile-link-head">
          <i class="pi pi-cloud" aria-hidden="true" />
          <span>{{ t('profile.link.title') }}</span>
          <Tag
            :value="t(`profile.runtime.${activeRunning ? 'running' : 'enrolled'}`)"
            :severity="activeRunning ? 'success' : 'warn'"
          />
        </div>
        <dl class="profile-link-details">
          <dt>{{ t('profile.link.control_url') }}</dt>
          <dd>{{ activeEnrolment.control_url }}</dd>
          <dt>{{ t('profile.link.device') }}</dt>
          <dd>{{ activeEnrolment.device_id }}</dd>
          <dt>{{ t('profile.link.org') }}</dt>
          <dd>{{ activeEnrolment.org_id }}</dd>
          <dt>{{ t('profile.link.networks') }}</dt>
          <dd>{{ activeEnrolment.networks }}</dd>
        </dl>
      </div>
    </div>
  </Dialog>
</template>

<style scoped lang="postcss">
.profile-body {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.profile-toolbar {
  display: flex;
  justify-content: flex-end;
}

.profile-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.profile-row {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border: 1px solid var(--p-content-border-color);
  border-radius: 10px;
}

.profile-row-active {
  border-color: var(--p-primary-color);
  background: var(--p-highlight-background);
}

.profile-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.profile-name {
  font-weight: 650;
}

.profile-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  color: var(--p-text-muted-color);
  font-size: 12px;
  overflow-wrap: anywhere;
}

.profile-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 2px;
}

.profile-empty {
  margin: 0;
  color: var(--p-text-muted-color);
  text-align: center;
}

.profile-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border: 1px dashed var(--p-content-border-color);
  border-radius: 10px;
}

.profile-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.profile-field label {
  font-size: 13px;
  font-weight: 600;
}

.profile-hint {
  color: var(--p-text-muted-color);
  white-space: pre-wrap;
}

.profile-form-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.profile-link {
  padding: 10px 12px;
  border: 1px solid var(--p-content-border-color);
  border-radius: 10px;
}

.profile-link-head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
}

.profile-link-details {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 4px 12px;
  margin: 8px 0 0;
  font-size: 12px;
}

.profile-link-details dt {
  color: var(--p-text-muted-color);
}

.profile-link-details dd {
  margin: 0;
  overflow-wrap: anywhere;
}
</style>
