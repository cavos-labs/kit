import type { WrapStore } from "../secret/DeviceSecret";
import { parseWrappedDEK, type WrappedDEK } from "../secret/wrap";
import { fromBase64, toBase64 } from "./encoding";
import { nativeModule } from "./NativeModule";

/**
 * The account key on React Native, wrapped to this device's hardware ECDH key,
 * kept in the app's native storage. The wrap opens only with that key, which
 * never leaves the Secure Enclave or Android Keystore, so a copy of the storage
 * (a backup restored on another phone) opens nothing.
 */
export function nativeWrapStore(): WrapStore {
  const key = (userId: string) => `cavos-kit:dek-wrap:${userId}`;
  return {
    async get(userId) {
      const stored = await nativeModule().getStoredValue(key(userId));
      if (!stored) return null;
      try {
        return parseWrappedDEK(fromBase64(stored));
      } catch {
        // Unreadable, so recovery restores the key and `put` replaces it.
        return null;
      }
    },
    async put(userId, wrap: WrappedDEK) {
      await nativeModule().setStoredValue(key(userId), toBase64(wrap));
    },
    async clear(userId) {
      await nativeModule().setStoredValue(key(userId), null);
    },
  };
}
