<script setup lang="ts">
import ToggleSwitch from 'primevue/toggleswitch';
import Button from 'primevue/button';
import { appearance, previewPalette, resetAppearance, THEME_MODES, THEME_PRESETS, isDark, type ThemePreset } from '../theme';
import { tr, type MessageKey } from '../i18n';

const swatch = (preset: ThemePreset) => {
    const p = previewPalette(preset, isDark.value);
    return [p.primary, p.surface, p.muted, p.border];
};
</script>

<template>
    <div class="ft-form">
        <div class="ft-field">
            <label>{{ tr('appearance.style') }}</label>
            <div class="ft-presets">
                <button v-for="preset in THEME_PRESETS" :key="preset" type="button" class="ft-preset"
                    :class="{ 'is-selected': appearance.preset === preset }" :data-preset="preset"
                    @click="appearance.preset = preset">
                    <div class="ft-preset-swatch"><i v-for="(color, index) in swatch(preset)" :key="index" :style="{ background: color }" /></div>
                    <strong>{{ tr(`preset.${preset}` as MessageKey) }}</strong>
                    <small>{{ tr(`preset.${preset}.desc` as MessageKey) }}</small>
                </button>
            </div>
        </div>
        <div class="ft-field">
            <label>{{ tr('appearance.mode') }}</label>
            <div class="ft-row">
                <Button v-for="mode in THEME_MODES" :key="mode" size="small" :data-mode="mode"
                    :label="tr(`appearance.mode_${mode}` as MessageKey)"
                    :severity="appearance.mode === mode ? undefined : 'secondary'"
                    :outlined="appearance.mode !== mode" @click="appearance.mode = mode" />
            </div>
        </div>
        <div class="ft-row"><ToggleSwitch v-model="appearance.rounded" input-id="ft-rounded" /><label for="ft-rounded">{{ tr('appearance.rounded') }}</label></div>
        <div class="ft-row"><ToggleSwitch v-model="appearance.transparent" input-id="ft-transparent" /><label for="ft-transparent">{{ tr('appearance.transparent') }}</label></div>
        <Button :label="tr('appearance.reset')" severity="secondary" outlined size="small" @click="resetAppearance" />
    </div>
</template>
