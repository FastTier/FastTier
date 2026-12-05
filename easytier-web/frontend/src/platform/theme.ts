// Appearance system ported from XiaoheiFS (frontend/src/theme.ts).
//
// XiaoheiFS maps palettes to Ant Design tokens; here the same presets feed
// PrimeVue's CSS variables plus a small set of `--ft-*` structure variables
// consumed by `shell.css`. Every preset is a different component language
// (radius, borders, elevation, navigation style, canvas), not just a hue.

import { computed, reactive, watch } from 'vue';

export type ThemeMode = 'auto' | 'light' | 'dark';
export type ThemePreset = 'minimal' | 'executive' | 'tech' | 'gold' | 'cute' | 'glass';
export const THEME_PRESETS: readonly ThemePreset[] = ['minimal', 'executive', 'tech', 'gold', 'cute', 'glass'];
export const THEME_MODES: readonly ThemeMode[] = ['auto', 'light', 'dark'];

type Palette = { primary: string; bg: string; surface: string; muted: string; border: string; text: string; secondary: string };
export type ThemeShape = 'flat' | 'outline' | 'editorial' | 'cut' | 'soft' | 'liquid';
export type NavActive = 'bar' | 'block' | 'pill' | 'glass';
type CanvasPattern = 'none' | 'grid' | 'dots' | 'aurora';

interface Structure {
    radius: number;
    controlRadius: number;
    controlHeight: number;
    density: number;
    shape: ThemeShape;
    buttonRadius: string;
    buttonWeight: number;
    buttonLetter: string;
    buttonTransform: string;
    cardRadius: string;
    cardBorderWidth: string;
    cardShadow: string;
    cardHoverShadow: string;
    cardHoverTransform: string;
    inputRadius: string;
    rowPadding: string;
    headTransform: string;
    navActive: NavActive;
    surfaceFilter: string;
    canvasPattern: CanvasPattern;
}

const structure: Record<ThemePreset, Structure> = {
    // No ornament: hairline borders, square-ish controls, flat surfaces, tight rhythm.
    minimal: {
        radius: 4, controlRadius: 4, controlHeight: 34, density: 0.92, shape: 'flat',
        buttonRadius: '4px', buttonWeight: 500, buttonLetter: '0', buttonTransform: 'none',
        cardRadius: '6px', cardBorderWidth: '1px', cardShadow: 'none',
        cardHoverShadow: 'none', cardHoverTransform: 'none',
        inputRadius: '4px', rowPadding: '10px', headTransform: 'none',
        navActive: 'bar', surfaceFilter: 'none', canvasPattern: 'none',
    },
    // Technical drawing: hard square edges, hairline rules, uppercase labels, grid canvas.
    tech: {
        radius: 0, controlRadius: 0, controlHeight: 32, density: 0.78, shape: 'outline',
        buttonRadius: '0', buttonWeight: 700, buttonLetter: '.06em', buttonTransform: 'translateY(-1px)',
        cardRadius: '0', cardBorderWidth: '1px', cardShadow: '0 0 0 1px rgb(8 98 212 / 10%)',
        cardHoverShadow: '0 0 0 1px var(--ft-primary), 0 8px 24px rgb(8 98 212 / 14%)', cardHoverTransform: 'none',
        inputRadius: '0', rowPadding: '7px', headTransform: 'uppercase',
        navActive: 'block', surfaceFilter: 'none', canvasPattern: 'grid',
    },
    // Navy chrome, electronic-blue accent, hairlines, zero elevation, pill navigation.
    executive: {
        radius: 8, controlRadius: 6, controlHeight: 38, density: 0.9, shape: 'editorial',
        buttonRadius: '6px', buttonWeight: 550, buttonLetter: '0', buttonTransform: 'none',
        cardRadius: '8px', cardBorderWidth: '1px', cardShadow: 'none',
        cardHoverShadow: '0 3px 14px rgb(13 40 66 / 10%)', cardHoverTransform: 'none',
        inputRadius: '6px', rowPadding: '11px', headTransform: 'uppercase',
        navActive: 'pill', surfaceFilter: 'none', canvasPattern: 'none',
    },
    // Obsidian and metal: near-black surfaces, brushed-gold accents.
    gold: {
        radius: 10, controlRadius: 8, controlHeight: 40, density: 0.95, shape: 'cut',
        buttonRadius: '8px', buttonWeight: 650, buttonLetter: '.01em', buttonTransform: 'translateY(-1px)',
        cardRadius: '10px', cardBorderWidth: '1px', cardShadow: '0 6px 18px rgb(23 32 51 / 8%)',
        cardHoverShadow: '0 12px 28px rgb(23 32 51 / 12%)', cardHoverTransform: 'translateY(-2px)',
        inputRadius: '8px', rowPadding: '11px', headTransform: 'uppercase',
        navActive: 'bar', surfaceFilter: 'none', canvasPattern: 'none',
    },
    // Soft toy: rounded surfaces, pill controls, candy shadows, springy hover, dotted canvas.
    cute: {
        radius: 16, controlRadius: 14, controlHeight: 44, density: 1.12, shape: 'soft',
        buttonRadius: '999px', buttonWeight: 700, buttonLetter: '0', buttonTransform: 'translateY(-3px) scale(1.02)',
        cardRadius: '16px', cardBorderWidth: '1px', cardShadow: '0 10px 24px rgb(24 120 99 / 12%)',
        cardHoverShadow: '0 18px 38px rgb(24 120 99 / 20%)', cardHoverTransform: 'translateY(-4px) rotate(-.4deg)',
        inputRadius: '12px', rowPadding: '13px', headTransform: 'none',
        navActive: 'pill', surfaceFilter: 'none', canvasPattern: 'dots',
    },
    // Liquid glass: translucent layered panes, blurred aurora canvas.
    glass: {
        radius: 22, controlRadius: 14, controlHeight: 42, density: 1.02, shape: 'liquid',
        buttonRadius: '14px', buttonWeight: 640, buttonLetter: '.01em', buttonTransform: 'translateY(-1px)',
        cardRadius: '26px', cardBorderWidth: '1px', cardShadow: '0 18px 48px rgb(23 38 84 / 18%)',
        cardHoverShadow: '0 26px 64px rgb(23 38 84 / 26%)', cardHoverTransform: 'translateY(-2px)',
        inputRadius: '14px', rowPadding: '12px', headTransform: 'none',
        navActive: 'glass', surfaceFilter: 'blur(22px) saturate(185%) brightness(1.04)', canvasPattern: 'aurora',
    },
};

const palettes: Record<ThemePreset, { light: Palette; dark: Palette }> = {
    minimal: {
        light: { primary: '#1677ff', bg: '#f5f7fa', surface: '#ffffff', muted: '#f0f2f5', border: '#d9dfe8', text: '#1f2937', secondary: '#667085' },
        dark: { primary: '#69a9ff', bg: '#141a22', surface: '#1d2632', muted: '#263240', border: '#394757', text: '#edf2f7', secondary: '#a4b1c1' },
    },
    tech: {
        light: { primary: '#0862d4', bg: '#edf5ff', surface: '#ffffff', muted: '#e5f0ff', border: '#b5cde9', text: '#122b48', secondary: '#526b87' },
        dark: { primary: '#54bcff', bg: '#081423', surface: '#102338', muted: '#163049', border: '#285071', text: '#e7f4ff', secondary: '#9db9d0' },
    },
    executive: {
        light: { primary: '#147caf', bg: '#f0f5fa', surface: '#ffffff', muted: '#eaf1f7', border: '#d8e2ec', text: '#10243a', secondary: '#4c647b' },
        dark: { primary: '#42c5ec', bg: '#081422', surface: '#0f2031', muted: '#11263a', border: '#21405a', text: '#edf6fc', secondary: '#8eabc5' },
    },
    gold: {
        light: { primary: '#e8a020', bg: '#f7f8fa', surface: '#ffffff', muted: '#eef1f6', border: '#e2e8f0', text: '#172033', secondary: '#5b6a82' },
        dark: { primary: '#ffb020', bg: '#0b1220', surface: '#121a29', muted: '#182335', border: '#24314a', text: '#e8eef7', secondary: '#93a3b8' },
    },
    cute: {
        light: { primary: '#187863', bg: '#edf9f3', surface: '#ffffff', muted: '#ddf4e9', border: '#add8c5', text: '#20483c', secondary: '#52756a' },
        dark: { primary: '#7bdfbc', bg: '#10231e', surface: '#1a352c', muted: '#24463b', border: '#3f6b5a', text: '#e5f7ed', secondary: '#a1c9b8' },
    },
    glass: {
        light: { primary: '#435ac7', bg: '#eaf0fb', surface: '#f9fbff', muted: '#e3eafa', border: '#b8c7e6', text: '#243450', secondary: '#586b8b' },
        dark: { primary: '#a5b7ff', bg: '#10182d', surface: '#202d47', muted: '#2a3855', border: '#516384', text: '#eef3ff', secondary: '#b2c0da' },
    },
};

export const isThemePreset = (value: unknown): value is ThemePreset => THEME_PRESETS.includes(value as ThemePreset);
export const isThemeMode = (value: unknown): value is ThemeMode => THEME_MODES.includes(value as ThemeMode);

// ------------------------------------------------------------------ colour

const channels = (hex: string) => [1, 3, 5].map(o => Number.parseInt(hex.slice(o, o + 2), 16));
const toHex = (c: number[]) => `#${c.map(v => Math.round(v).toString(16).padStart(2, '0')).join('')}`;

export function mixHex(color: string, target: string, amount: number): string {
    const from = channels(color);
    const to = channels(target);
    return toHex(from.map((v, i) => v + (to[i] - v) * amount));
}

function withAlpha(hex: string, alpha: number): string {
    const [r, g, b] = channels(hex);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function readableOn(hex: string): string {
    const [r, g, b] = channels(hex).map(v => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b > 0.4 ? '#111827' : '#ffffff';
}

const SCALE_STEPS = [0, 50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950] as const;

/** Interpolates a full PrimeVue surface scale between anchor colours. */
function surfaceScale(anchors: Record<number, string>): Record<number, string> {
    const known = Object.keys(anchors).map(Number).sort((a, b) => a - b);
    const out: Record<number, string> = {};
    for (const step of SCALE_STEPS) {
        if (anchors[step]) {
            out[step] = anchors[step];
            continue;
        }
        const lower = [...known].reverse().find(k => k < step) ?? known[0];
        const upper = known.find(k => k > step) ?? known[known.length - 1];
        out[step] = mixHex(anchors[lower], anchors[upper], lower === upper ? 0 : (step - lower) / (upper - lower));
    }
    return out;
}

function primaryScale(primary: string): Record<number, string> {
    const light: Record<number, number> = { 50: 0.92, 100: 0.82, 200: 0.64, 300: 0.46, 400: 0.24 };
    const dark: Record<number, number> = { 600: 0.12, 700: 0.26, 800: 0.4, 900: 0.54, 950: 0.7 };
    const out: Record<number, string> = { 500: primary };
    for (const [step, amount] of Object.entries(light)) out[+step] = mixHex(primary, '#ffffff', amount);
    for (const [step, amount] of Object.entries(dark)) out[+step] = mixHex(primary, '#000000', amount);
    return out;
}

// -------------------------------------------------------------- appearance

export interface Appearance {
    preset: ThemePreset;
    mode: ThemeMode;
    rounded: boolean;
    transparent: boolean;
    font: 'mixed' | 'mono';
}

export const DEFAULT_APPEARANCE: Appearance = { preset: 'executive', mode: 'auto', rounded: true, transparent: false, font: 'mixed' };

export function previewPalette(preset: ThemePreset, dark: boolean): Palette {
    return palettes[preset][dark ? 'dark' : 'light'];
}

export function presetShape(preset: ThemePreset): ThemeShape {
    return structure[preset].shape;
}

/** Every CSS variable for one preset/mode combination. Pure, so it is testable. */
export function buildVariables(appearance: Appearance, dark: boolean): Record<string, string> {
    const { preset, rounded, transparent } = appearance;
    const def = structure[preset];
    const p = palettes[preset][dark ? 'dark' : 'light'];
    const executive = preset === 'executive';

    const primaryHover = mixHex(p.primary, dark ? '#ffffff' : '#000000', 0.12);
    const primaryActive = mixHex(p.primary, dark ? '#ffffff' : '#000000', 0.2);
    const chrome = executive ? (dark ? '#06111d' : '#10243a') : p.surface;
    const chromeText = executive ? (dark ? '#eaf7ff' : '#eff8ff') : p.text;
    const chromeMuted = executive ? (dark ? '#8eacbf' : '#a8c1d4') : p.secondary;
    // The rail shares the canvas tint so it never reads as a white slab on a coloured page.
    const sidebar = executive ? (dark ? '#0a1928' : '#f7fafd') : mixHex(p.bg, p.muted, dark ? 0.5 : 0.45);
    const sidebarText = executive && !dark ? p.text : chromeText;
    const sidebarMuted = executive && !dark ? p.secondary : chromeMuted;

    const surface = transparent ? withAlpha(p.surface, dark ? 0.58 : 0.62) : preset === 'glass' ? `${p.surface}dc` : p.surface;
    const muted = transparent ? withAlpha(p.muted, dark ? 0.5 : 0.55) : p.muted;
    const control = transparent ? withAlpha(p.surface, dark ? 0.46 : 0.5) : p.surface;
    const backdrop = transparent ? 'blur(18px) saturate(155%)' : def.surfaceFilter;

    const controlRadius = rounded ? `${def.controlRadius}px` : '2px';
    const cardRadius = rounded ? def.cardRadius : '2px';
    const radiusSmall = rounded ? `${Math.max(2, def.controlRadius - 2)}px` : '2px';
    const radiusLarge = rounded ? `${def.radius}px` : '2px';
    const buttonRadius = rounded ? def.buttonRadius : '2px';

    const canvas = transparent
        ? [
            `radial-gradient(ellipse 62% 52% at 12% 0%, ${p.primary}${dark ? '3d' : '26'}, transparent 62%)`,
            `radial-gradient(ellipse 55% 48% at 92% 92%, ${p.primary}${dark ? '2b' : '1a'}, transparent 58%)`,
            p.bg,
        ].join(', ')
        : def.canvasPattern === 'aurora'
            ? [
                `radial-gradient(ellipse 78% 58% at 16% 0%, ${p.primary}${dark ? '4d' : '38'}, transparent 62%)`,
                `radial-gradient(ellipse 62% 52% at 92% 100%, ${p.primary}${dark ? '33' : '26'}, transparent 60%)`,
                p.bg,
            ].join(', ')
            : def.canvasPattern === 'grid'
                ? `linear-gradient(${p.primary}14 1px, transparent 1px), linear-gradient(90deg, ${p.primary}14 1px, transparent 1px), ${p.bg}`
                : def.canvasPattern === 'dots'
                    ? `radial-gradient(${p.primary}22 1.5px, transparent 1.6px), ${p.bg}`
                    : p.bg;
    const canvasSize = def.canvasPattern === 'grid' ? '28px 28px, 28px 28px, auto' : def.canvasPattern === 'dots' && !transparent ? '22px 22px, auto' : 'auto';

    const scale = surfaceScale(
        dark
            ? { 0: p.text, 400: p.secondary, 700: p.border, 800: p.muted, 900: p.surface, 950: p.bg }
            : { 0: p.surface, 50: p.bg, 100: p.muted, 200: p.border, 500: p.secondary, 700: p.text, 950: mixHex(p.text, '#000000', 0.5) },
    );
    const primaries = primaryScale(p.primary);

    const vars: Record<string, string> = {
        // Application variables.
        '--ft-primary': p.primary,
        '--ft-primary-soft': `${p.primary}18`,
        '--ft-primary-contrast': readableOn(p.primary),
        '--ft-bg': p.bg,
        '--ft-surface': surface,
        '--ft-muted': muted,
        '--ft-border': p.border,
        '--ft-text': p.text,
        '--ft-secondary': p.secondary,
        '--ft-chrome': preset === 'tech'
            ? (dark ? 'linear-gradient(110deg, #12385b, #0c2842)' : 'linear-gradient(110deg, #dcecff, #f6faff)')
            : preset === 'glass' || transparent ? surface : executive ? chrome : `${p.surface}f5`,
        '--ft-chrome-text': chromeText,
        '--ft-chrome-muted': chromeMuted,
        '--ft-sidebar': transparent ? withAlpha(sidebar, dark ? 0.55 : 0.6) : sidebar,
        '--ft-sidebar-text': sidebarText,
        '--ft-sidebar-muted': sidebarMuted,
        '--ft-canvas': canvas,
        '--ft-canvas-size': canvasSize,
        '--ft-backdrop': backdrop,
        '--ft-radius': radiusLarge,
        '--ft-radius-sm': radiusSmall,
        '--ft-control-radius': controlRadius,
        '--ft-control-height': `${def.controlHeight}px`,
        '--ft-density': String(def.density),
        '--ft-card-radius': cardRadius,
        '--ft-card-border-width': def.cardBorderWidth,
        '--ft-card-shadow': def.cardShadow,
        '--ft-card-hover-shadow': def.cardHoverShadow,
        '--ft-card-hover-transform': def.cardHoverTransform,
        '--ft-row-pad': def.rowPadding,
        '--ft-head-transform': def.headTransform,
        '--ft-btn-weight': String(def.buttonWeight),
        '--ft-btn-letter': def.buttonLetter,
        '--ft-btn-hover-transform': def.buttonTransform,
        // PrimeVue semantic tokens (unlayered, so they win over the preset layer).
        '--p-primary-color': p.primary,
        '--p-primary-hover-color': primaryHover,
        '--p-primary-active-color': primaryActive,
        '--p-primary-contrast-color': readableOn(p.primary),
        '--p-highlight-background': `${p.primary}22`,
        '--p-highlight-focus-background': `${p.primary}33`,
        '--p-highlight-color': dark ? p.text : mixHex(p.primary, '#000000', 0.2),
        '--p-content-background': surface,
        '--p-content-border-color': p.border,
        '--p-content-hover-background': muted,
        '--p-content-hover-color': p.text,
        '--p-text-color': p.text,
        '--p-text-hover-color': p.text,
        '--p-text-muted-color': p.secondary,
        '--p-text-hover-muted-color': p.text,
        '--p-form-field-background': control,
        '--p-form-field-filled-background': muted,
        '--p-form-field-border-color': p.border,
        '--p-form-field-hover-border-color': mixHex(p.border, p.primary, 0.5),
        '--p-form-field-focus-border-color': p.primary,
        '--p-form-field-color': p.text,
        '--p-form-field-border-radius': def.inputRadius === '0' ? '0' : controlRadius,
        '--p-overlay-select-background': mixHex(p.surface, p.bg, 0.0),
        '--p-overlay-select-border-color': p.border,
        '--p-overlay-popover-background': mixHex(p.surface, p.bg, 0.0),
        '--p-overlay-popover-border-color': p.border,
        '--p-overlay-modal-background': mixHex(p.surface, p.bg, 0.0),
        '--p-overlay-modal-border-color': p.border,
        '--p-border-radius-xs': '2px',
        '--p-border-radius-sm': radiusSmall,
        '--p-border-radius-md': controlRadius,
        '--p-border-radius-lg': cardRadius,
        '--p-border-radius-xl': radiusLarge,
        '--p-button-border-radius': buttonRadius,
        '--p-card-border-radius': cardRadius,
    };
    for (const step of SCALE_STEPS) vars[`--p-surface-${step}`] = scale[step];
    for (const [step, value] of Object.entries(primaries)) vars[`--p-primary-${step}`] = value;
    return vars;
}

export function buildCss(appearance: Appearance, dark: boolean): string {
    const body = Object.entries(buildVariables(appearance, dark)).map(([k, v]) => `${k}:${v}`).join(';');
    return `:root{${body}}`;
}

// ------------------------------------------------------------------- store

const STORAGE_KEY = 'ft-appearance';
const STYLE_ID = 'ft-appearance-style';

function load(): Appearance {
    try {
        const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '{}');
        return {
            preset: isThemePreset(raw.preset) ? raw.preset : DEFAULT_APPEARANCE.preset,
            mode: isThemeMode(raw.mode) ? raw.mode : DEFAULT_APPEARANCE.mode,
            rounded: typeof raw.rounded === 'boolean' ? raw.rounded : DEFAULT_APPEARANCE.rounded,
            transparent: typeof raw.transparent === 'boolean' ? raw.transparent : DEFAULT_APPEARANCE.transparent,
            font: raw.font === 'mono' ? 'mono' : DEFAULT_APPEARANCE.font,
        };
    } catch {
        return { ...DEFAULT_APPEARANCE };
    }
}

export const appearance = reactive<Appearance>(load());

const media = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
const systemDark = reactive({ value: media?.matches ?? false });
media?.addEventListener('change', event => { systemDark.value = event.matches; });

export const isDark = computed(() => appearance.mode === 'dark' || (appearance.mode === 'auto' && systemDark.value));

let applied = false;

/** Writes the current appearance to the document. Safe to call repeatedly. */
export function applyAppearance() {
    const root = document.documentElement;
    let style = document.getElementById(STYLE_ID) as HTMLStyleElement | null;
    if (!style) {
        style = document.createElement('style');
        style.id = STYLE_ID;
        document.head.appendChild(style);
    }
    style.textContent = buildCss(appearance, isDark.value);
    root.classList.toggle('app-dark', isDark.value);
    root.dataset.ftTheme = appearance.preset;
    root.dataset.ftShape = structure[appearance.preset].shape;
    root.dataset.ftNav = structure[appearance.preset].navActive;
    root.dataset.ftMode = isDark.value ? 'dark' : 'light';
    root.dataset.ftRounded = String(appearance.rounded);
    root.dataset.ftTransparent = String(appearance.transparent);
    root.dataset.ftFont = appearance.font;
    applied = true;
}

/** Removes the platform appearance so the legacy console can restore its own. */
export function clearAppearance() {
    document.getElementById(STYLE_ID)?.remove();
    const root = document.documentElement;
    for (const key of ['ftTheme', 'ftShape', 'ftNav', 'ftMode', 'ftRounded', 'ftTransparent', 'ftFont']) delete root.dataset[key];
    applied = false;
}

export function initAppearance() {
    watch(
        () => [appearance.preset, appearance.mode, appearance.rounded, appearance.transparent, appearance.font, isDark.value],
        () => {
            localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...appearance }));
            if (applied) applyAppearance();
        },
    );
}

export function resetAppearance() {
    Object.assign(appearance, DEFAULT_APPEARANCE);
}
