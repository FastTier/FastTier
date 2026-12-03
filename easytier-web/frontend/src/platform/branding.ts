import { ref } from 'vue';
import { api } from './api';

/** White-label identity served by `GET /branding`; the built-in name is the fallback. */
export const brand = ref({ name: 'FastTier', logo_url: '' });

export const brandName = () => brand.value.name;

export async function loadBranding() {
    try {
        const loaded = await api.branding();
        brand.value = { name: loaded.name || 'FastTier', logo_url: loaded.logo_url || '' };
    } catch { /* the built-in name stays */ }
    document.title = brand.value.name;
}
