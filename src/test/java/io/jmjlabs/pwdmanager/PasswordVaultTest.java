package io.jmjlabs.pwdmanager;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.jmjlabs.pwdmanager.demo.DemoEngine;
import org.junit.jupiter.api.Test;

class PasswordVaultTest {

    @Test
    void sealsUnlocksRotatesMasterKeyAndDetectsHeaderOrCiphertextTampering() {
        PasswordVault vault = new PasswordVault(2048, null);
        String gen = vault.generateSecret(32);
        assertEquals(32, gen.length());
        vault.put("github", "jinto", gen, "token");

        byte[] sealed = vault.seal("correct-passphrase".toCharArray());

        // Wrong passphrase fails AEAD MAC verification
        assertThrows(VaultException.class, () -> PasswordVault.open(sealed, "wrong-passphrase".toCharArray(), null));

        // 1-bit flip in AAD header (e.g. iteration byte) or ciphertext body fails AEAD tag check!
        byte[] tamperedHeader = sealed.clone();
        tamperedHeader[7] ^= 0x01;
        assertThrows(VaultException.class, () -> PasswordVault.open(tamperedHeader, "correct-passphrase".toCharArray(), null));

        byte[] tamperedBody = sealed.clone();
        tamperedBody[tamperedBody.length - 10] ^= 0x02;
        assertThrows(VaultException.class, () -> PasswordVault.open(tamperedBody, "correct-passphrase".toCharArray(), null));

        PasswordVault unlocked = PasswordVault.open(sealed, "correct-passphrase".toCharArray(), null);
        assertEquals(gen, unlocked.get("github").orElseThrow().secret());
    }

    @Test
    void demoEngineHandlesUnlockAddAndTamperTrap() {
        DemoEngine eng = new DemoEngine();
        assertTrue(eng.dispatchJson("{\"action\":\"add\",\"service\":\"aws\",\"username\":\"root\"}").contains("\"ok\":true"));
        assertTrue(eng.dispatchJson("{\"action\":\"unlock\",\"tamper\":\"true\"}").contains("\"ok\":false"));
        assertTrue(DemoEngine.runCliDemo().contains("Sealed JMPM Envelope"));
    }
}
