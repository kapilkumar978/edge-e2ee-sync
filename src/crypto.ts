export interface EncryptedPayload { iv: string; ciphertext: string; }
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const toBase64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const fromBase64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function deriveRoomKey(passphrase: string, roomId: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", encoder.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: encoder.encode("room:" + roomId), iterations: 150000, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
}

export async function encryptMessage(key: CryptoKey, data: unknown): Promise<EncryptedPayload> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const buf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(JSON.stringify(data)));
  return { iv: toBase64(iv), ciphertext: toBase64(new Uint8Array(buf)) };
}

export async function decryptMessage<T>(key: CryptoKey, payload: EncryptedPayload): Promise<T> {
  const buf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(payload.iv) }, key, fromBase64(payload.ciphertext));
  return JSON.parse(decoder.decode(buf)) as T;
}
