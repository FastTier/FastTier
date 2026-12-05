<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId } from 'vue';
import ToggleSwitch from 'primevue/toggleswitch';
import { appearance, buildVariables, isDark, resetAppearance, THEME_MODES, THEME_PRESETS } from '../theme';
import { locale, setLocale, tr, type MessageKey } from '../i18n';

const id = useId();
const details = ref<HTMLDetailsElement>();
const trigger = ref<HTMLElement>();
const language = ref<HTMLDetailsElement>();
const languageTrigger = ref<HTMLElement>();
const modeIcons = { auto: 'pi-desktop', light: 'pi-sun', dark: 'pi-moon' };
const previews = computed(() => THEME_PRESETS.map(preset => ({
    preset,
    style: buildVariables({ ...appearance, preset }, isDark.value),
})));

function closeOnOutsideClick(event: PointerEvent) {
    for (const panel of [details.value, language.value]) {
        if (panel?.open && !event.composedPath().includes(panel)) panel.open = false;
    }
}

function closeOnEscape(event: KeyboardEvent) {
    if (!details.value?.open) return;
    event.stopPropagation();
    details.value.open = false;
    trigger.value?.focus();
}

function closeLanguage(event?: KeyboardEvent) {
    if (!language.value?.open) return;
    event?.stopPropagation();
    language.value.open = false;
    languageTrigger.value?.focus();
}

function selectLanguage(value: 'zh' | 'en') {
    setLocale(value);
    closeLanguage();
}

onMounted(() => document.addEventListener('pointerdown', closeOnOutsideClick));
onUnmounted(() => document.removeEventListener('pointerdown', closeOnOutsideClick));
</script>

<template>
    <div class="ft-appearance-controls">
        <details ref="language" :name="`${id}-panel`" class="ft-appearance-control" @keydown.esc="closeLanguage($event)">
            <summary ref="languageTrigger" class="ft-appearance-trigger" :aria-label="locale === 'zh' ? '语言' : 'Language'" data-testid="language-open">
                <i class="pi pi-globe" aria-hidden="true" />
            </summary>
            <div class="ft-appearance-panel ft-language-panel">
                <div class="ft-mode-segment" role="group" :aria-label="locale === 'zh' ? '语言' : 'Language'">
                    <button type="button" lang="zh-CN" :aria-pressed="locale === 'zh'" @click="selectLanguage('zh')">简体中文</button>
                    <button type="button" lang="en" :aria-pressed="locale === 'en'" @click="selectLanguage('en')">English</button>
                </div>
            </div>
        </details>
        <details ref="details" :name="`${id}-panel`" class="ft-appearance-control" @keydown.esc="closeOnEscape">
            <summary ref="trigger" class="ft-appearance-trigger" :aria-label="tr('appearance.title')"
                :title="tr('appearance.title')" data-testid="appearance-open">
                <i class="pi pi-palette" aria-hidden="true" />
            </summary>
            <section class="ft-appearance-panel" :aria-labelledby="`${id}-title`">
                <header class="ft-appearance-head">
                    <h2 :id="`${id}-title`">{{ tr('appearance.title') }}</h2>
                    <button type="button" class="ft-appearance-reset" :title="tr('appearance.reset')"
                        :aria-label="tr('appearance.reset')" @click="resetAppearance">
                        <i class="pi pi-refresh" aria-hidden="true" />
                    </button>
                </header>
                <fieldset class="ft-appearance-themes">
                    <legend>{{ tr('appearance.style') }}</legend>
                    <div class="ft-presets">
                        <label v-for="{ preset, style } in previews" :key="preset" class="ft-preset"
                            :class="{ 'is-selected': appearance.preset === preset }" :data-preset="preset">
                            <input v-model="appearance.preset" type="radio" :name="`${id}-preset`" :value="preset" />
                            <span class="ft-preset-preview" :style="style" aria-hidden="true">
                                <span class="ft-preview-chrome" />
                                <span class="ft-preview-sidebar"><i /><i /><i /></span>
                                <span class="ft-preview-main"><i /><span><b /><b /></span><em /></span>
                            </span>
                            <span class="ft-preset-text">
                                <strong>{{ tr(`preset.${preset}` as MessageKey) }}</strong>
                                <small>{{ tr(`preset.${preset}.desc` as MessageKey) }}</small>
                            </span>
                            <i v-if="appearance.preset === preset" class="pi pi-check ft-preset-check" aria-hidden="true" />
                        </label>
                    </div>
                </fieldset>
                <div class="ft-appearance-row">
                    <strong :id="`${id}-mode`">{{ tr('appearance.mode') }}</strong>
                    <div class="ft-mode-segment" role="group" :aria-labelledby="`${id}-mode`">
                        <button v-for="mode in THEME_MODES" :key="mode" type="button" :data-mode="mode"
                            :aria-pressed="appearance.mode === mode" @click="appearance.mode = mode">
                            <i class="pi" :class="modeIcons[mode]" aria-hidden="true" />
                            {{ tr(`appearance.mode_${mode}` as MessageKey) }}
                        </button>
                    </div>
                </div>
                <div class="ft-appearance-row">
                    <label :for="`${id}-transparent`">{{ tr('appearance.transparent') }}</label>
                    <ToggleSwitch v-model="appearance.transparent" :input-id="`${id}-transparent`" />
                </div>
                <div class="ft-appearance-row">
                    <label :for="`${id}-rounded`">{{ tr('appearance.rounded') }}</label>
                    <ToggleSwitch v-model="appearance.rounded" :input-id="`${id}-rounded`" />
                </div>
                <div class="ft-appearance-row">
                    <label :for="`${id}-font`">{{ tr('appearance.font') }}</label>
                    <select :id="`${id}-font`" v-model="appearance.font" class="p-inputtext" data-testid="appearance-font">
                        <option value="mixed">{{ tr('appearance.font_mixed') }}</option>
                        <option value="mono">{{ tr('appearance.font_mono') }}</option>
                    </select>
                </div>
            </section>
        </details>
    </div>
</template>
