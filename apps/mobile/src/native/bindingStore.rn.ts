/**
 * `BindingStore` backed by `expo-secure-store` (Keychain / EncryptedSharedPreferences).
 * RN-only. See ../core/types.ts for what this persists and, more importantly,
 * what it deliberately never does — no NID, no biometric sample, no session
 * token, no key material.
 */
import * as SecureStore from 'expo-secure-store';
import type { BindingStore, PersistedBinding } from '../core/types.js';

/** Not a secret, but identity-linked — excluded from cloud/iCloud backup. */
const KEY = 'sdid.binding';

export class SecureStoreBindingStore implements BindingStore {
  async load(): Promise<PersistedBinding | null> {
    const raw = await SecureStore.getItemAsync(KEY);
    if (raw === null) return null;
    // Written only by `save()` below, so a parse failure means the stored
    // value predates a shape change, not a value worth trying to salvage.
    return JSON.parse(raw) as PersistedBinding;
  }

  async save(binding: PersistedBinding): Promise<void> {
    await SecureStore.setItemAsync(KEY, JSON.stringify(binding), {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
  }

  async clear(): Promise<void> {
    await SecureStore.deleteItemAsync(KEY);
  }
}
