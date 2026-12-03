// Browser side of the passkey ceremonies: convert between base64url (what the
// API carries) and the ArrayBuffers WebAuthn expects.
import { ApiError, type PasskeyAssertion, type PasskeyAssertionOptions, type PasskeyRegistration, type PasskeyRegistrationOptions } from './api';

const toBytes = (value: string): Uint8Array => {
    const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
    const binary = atob(padded);
    return Uint8Array.from(binary, character => character.charCodeAt(0));
};

const toBase64url = (value: ArrayBuffer): string => {
    let binary = '';
    for (const byte of new Uint8Array(value)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

export const passkeysSupported = () =>
    typeof window !== 'undefined' && 'PublicKeyCredential' in window && 'credentials' in navigator;

/** Maps the browser's cancellation and duplicate errors onto API-shaped codes. */
const failure = (error?: unknown): Error => {
    if (error instanceof ApiError) return error;
    const name = error instanceof Error ? error.name : '';
    if (name === 'InvalidStateError') return new ApiError(409, 'credential_taken');
    return new ApiError(0, 'passkey_cancelled');
};

export async function createPasskey(options: PasskeyRegistrationOptions, name: string): Promise<PasskeyRegistration> {
    let credential: PublicKeyCredential | null;
    try {
        credential = await navigator.credentials.create({
            publicKey: {
                challenge: toBytes(options.challenge),
                rp: { id: options.rp.id, name: options.rp.name },
                user: { id: toBytes(options.user.id), name: options.user.name, displayName: options.user.display_name },
                pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
                timeout: 60_000,
                attestation: 'none',
                authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
                excludeCredentials: options.exclude.map(item => ({
                    type: 'public-key' as const,
                    id: toBytes(item.id),
                    transports: item.transports as AuthenticatorTransport[],
                })),
            },
        }) as PublicKeyCredential | null;
    } catch (error) { throw failure(error); }
    if (!credential) throw failure();
    const response = credential.response as AuthenticatorAttestationResponse;
    return {
        challenge_id: options.challenge_id,
        id: toBase64url(credential.rawId),
        client_data_json: toBase64url(response.clientDataJSON),
        attestation_object: toBase64url(response.attestationObject),
        transports: response.getTransports?.() ?? [],
        name,
    };
}

export async function assertPasskey(options: PasskeyAssertionOptions): Promise<PasskeyAssertion> {
    let credential: PublicKeyCredential | null;
    try {
        credential = await navigator.credentials.get({
            publicKey: {
                challenge: toBytes(options.challenge),
                rpId: options.rp_id,
                allowCredentials: options.allow.map(item => ({
                    type: 'public-key' as const,
                    id: toBytes(item.id),
                    transports: item.transports as AuthenticatorTransport[],
                })),
                timeout: 60_000,
                userVerification: 'required',
            },
        }) as PublicKeyCredential | null;
    } catch (error) { throw failure(error); }
    if (!credential) throw failure();
    const response = credential.response as AuthenticatorAssertionResponse;
    return {
        challenge_id: options.challenge_id,
        id: toBase64url(credential.rawId),
        client_data_json: toBase64url(response.clientDataJSON),
        authenticator_data: toBase64url(response.authenticatorData),
        signature: toBase64url(response.signature),
    };
}
