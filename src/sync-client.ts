import { deriveRoomKey, decryptMessage, EncryptedPayload, encryptMessage } from "./crypto.js";

export interface SyncClientOptions {
  wsUrl: string;
  roomId: string;
  passphrase: string;
  onMessage?: (data: unknown) => void;
}

export class EdgeSyncClient {
  private ws?: WebSocket;
  private key?: CryptoKey;
  constructor(private readonly options: SyncClientOptions) {}

  async connect(): Promise<void> {
    this.key = await deriveRoomKey(this.options.passphrase, this.options.roomId);
    this.ws = new WebSocket(this.options.wsUrl + "?room=" + encodeURIComponent(this.options.roomId));
    this.ws.addEventListener("message", async (event) => {
      if (!this.key || !this.options.onMessage) return;
      const raw = JSON.parse(String(event.data));
      if (raw.type === "encrypted" && raw.payload) {
        this.options.onMessage(await decryptMessage(this.key, raw.payload as EncryptedPayload));
      }
    });
  }

  async broadcast(data: unknown): Promise<void> {
    if (!this.key || !this.ws || this.ws.readyState !== WebSocket.OPEN) throw new Error("Not connected");
    const payload = await encryptMessage(this.key, data);
    this.ws.send(JSON.stringify({ type: "encrypted", roomId: this.options.roomId, payload }));
  }

  close(): void { this.ws?.close(); }
}
