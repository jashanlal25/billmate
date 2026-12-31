package com.billmate.nativeapp;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONException;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Encrypts offline pharmacy records with a non-exportable Android Keystore key. */
final class OfflineCrypto {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "billmate.offline.records.v1";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private OfflineCrypto() {}

    private static SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        java.security.Key existing = store.getKey(ALIAS, null);
        if (existing instanceof SecretKey) return (SecretKey) existing;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return generator.generateKey();
    }

    static String encrypt(String plainText) throws JSONException {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key());
            byte[] iv = cipher.getIV();
            byte[] encrypted = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            byte[] packed = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, packed, 0, iv.length);
            System.arraycopy(encrypted, 0, packed, iv.length, encrypted.length);
            return "enc1:" + Base64.encodeToString(packed, Base64.NO_WRAP);
        } catch (Exception error) {
            throw new JSONException("Could not encrypt offline record: " + error.getClass().getSimpleName());
        }
    }

    static String decrypt(String stored) throws JSONException {
        if (stored == null || !stored.startsWith("enc1:")) {
            throw new JSONException("Offline record is not encrypted; refusing to read plaintext data.");
        }
        try {
            byte[] packed = Base64.decode(stored.substring(5), Base64.NO_WRAP);
            if (packed.length <= IV_BYTES) throw new IllegalArgumentException("Invalid encrypted payload");
            byte[] iv = new byte[IV_BYTES];
            byte[] encrypted = new byte[packed.length - IV_BYTES];
            System.arraycopy(packed, 0, iv, 0, IV_BYTES);
            System.arraycopy(packed, IV_BYTES, encrypted, 0, encrypted.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(TAG_BITS, iv));
            return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
        } catch (Exception error) {
            throw new JSONException("Could not decrypt offline record: " + error.getClass().getSimpleName());
        }
    }
}
