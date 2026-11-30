import { definePreset } from '@primeuix/themes';
import Aura from '@primeuix/themes/aura';

// FastTier brand theme: indigo primary on a cool, slightly blue-tinted neutral
// scale. Shared by the web console and the desktop / mobile app so both read
// as one product.
const surface = {
    0: '#ffffff', 50: '#f6f7fb', 100: '#eef0f6', 200: '#e1e4ee',
    300: '#cdd2e0', 400: '#98a0b6', 500: '#6a7389', 600: '#4d566b',
    700: '#373f52', 800: '#232a3b', 900: '#161b2a', 950: '#0d1120',
};

export const FastTierTheme = definePreset(Aura, {
    semantic: {
        primary: {
            50: '{indigo.50}', 100: '{indigo.100}', 200: '{indigo.200}',
            300: '{indigo.300}', 400: '{indigo.400}', 500: '{indigo.500}',
            600: '{indigo.600}', 700: '{indigo.700}', 800: '{indigo.800}',
            900: '{indigo.900}', 950: '{indigo.950}',
        },
        formField: {
            borderRadius: '8px',
        },
        colorScheme: {
            light: {
                surface,
                primary: {
                    color: '{primary.600}',
                    inverseColor: '#ffffff',
                    hoverColor: '{primary.700}',
                    activeColor: '{primary.800}',
                },
                highlight: {
                    background: '{primary.50}',
                    focusBackground: '{primary.100}',
                    color: '{primary.700}',
                    focusColor: '{primary.800}',
                },
            },
            dark: {
                surface,
                primary: {
                    color: '{primary.400}',
                    inverseColor: '{surface.950}',
                    hoverColor: '{primary.300}',
                    activeColor: '{primary.200}',
                },
                highlight: {
                    background: 'color-mix(in srgb, {primary.400}, transparent 84%)',
                    focusBackground: 'color-mix(in srgb, {primary.400}, transparent 76%)',
                    color: 'rgba(255,255,255,.87)',
                    focusColor: 'rgba(255,255,255,.87)',
                },
            },
        },
    },
    components: {
        button: {
            root: {
                borderRadius: '8px',
            },
        },
        card: {
            root: {
                borderRadius: '12px',
                shadow: 'none',
            },
        },
    },
});

export default FastTierTheme;
