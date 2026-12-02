import { useToast } from 'primevue/usetoast';
import { useConfirm } from 'primevue/useconfirm';
import { errorText, locale, tr } from './i18n';

export function useNotify() {
    const toast = useToast();
    return {
        ok: (summary: string) => toast.add({ severity: 'success', summary, life: 2500 }),
        fail: (error: unknown) => toast.add({ severity: 'error', summary: errorText(error), life: 5000 }),
    };
}

export function useConfirmDelete() {
    const confirm = useConfirm();
    return (name: string, action: () => Promise<void> | void) => confirm.require({
        message: tr('common.confirm_delete', { name }),
        header: tr('common.delete'),
        icon: 'pi pi-exclamation-triangle',
        rejectProps: { label: tr('common.cancel'), severity: 'secondary', outlined: true },
        acceptProps: { label: tr('common.delete'), severity: 'danger' },
        accept: () => { void action(); },
    });
}

export function formatTime(seconds: number | null | undefined): string {
    if (!seconds) return tr('common.never');
    return new Date(seconds * 1000).toLocaleString(locale.value === 'zh' ? 'zh-CN' : 'en-GB', { hour12: false });
}

export async function copyText(text: string): Promise<boolean> {
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch {
        return false;
    }
}
