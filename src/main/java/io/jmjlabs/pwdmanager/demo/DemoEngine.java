package io.jmjlabs.pwdmanager.demo;

import io.jmjlabs.pwdmanager.CryptoCore;
import io.jmjlabs.pwdmanager.PasswordVault;
import io.jmjlabs.pwdmanager.VaultException;

public final class DemoEngine {
    private byte[] sealedBlob;
    private String currentMaster = "kochi-master-vault-2026!";

    public DemoEngine() {
        resetVault();
    }

    private void resetVault() {
        currentMaster = "kochi-master-vault-2026!";
        PasswordVault v = new PasswordVault(4096, null);
        v.put("github.com/jmjlabs", "jinto", v.generateSecret(24), "Primary org token");
        v.put("postgres-prod", "db_admin", v.generateSecret(28), "Primary OLTP cluster");
        sealedBlob = v.seal(currentMaster.toCharArray());
    }

    public String dispatchJson(String requestJson) {
        String action = extractJsonString(requestJson, "action", "unlock");
        String master = extractJsonString(requestJson, "master", currentMaster);
        String svc = extractJsonString(requestJson, "service", "redis-cache");
        String user = extractJsonString(requestJson, "username", "ops");
        boolean tamper = "true".equalsIgnoreCase(extractJsonString(requestJson, "tamper", "false"));

        try {
            if ("reset".equals(action)) {
                resetVault();
                master = currentMaster;
            }

            byte[] workingBlob = sealedBlob.clone();
            if (tamper && workingBlob.length > 40) {
                workingBlob[workingBlob.length - 5] ^= 0x55;
            }

            PasswordVault unlocked = PasswordVault.open(workingBlob, master.toCharArray(), null);
            if ("add".equals(action)) {
                unlocked.put(svc, user, unlocked.generateSecret(22), "Added via AEAD vault UI");
                sealedBlob = unlocked.seal(master.toCharArray());
                workingBlob = sealedBlob;
            } else if ("rotate".equals(action)) {
                String newMaster = svc.isEmpty() ? (master + "-rotated") : svc;
                currentMaster = newMaster;
                sealedBlob = unlocked.seal(newMaster.toCharArray());
                workingBlob = sealedBlob;
            }

            StringBuilder report = new StringBuilder();
            report.append(";; JMPM Binary Envelope : ").append(workingBlob.length)
                    .append(" bytes (16B salt + 12B nonce + ChaCha20 ciphertext + 32B HMAC-SHA256 tag)\n");
            report.append(";; PBKDF2-SHA256 Cost   : ").append(unlocked.kdfIterations()).append(" rounds\n");
            report.append(";; Header+Ciphertext Hex: ")
                    .append(CryptoCore.toHex(workingBlob).substring(0, Math.min(96, workingBlob.length * 2))).append("...\n\n");
            report.append("--- Decrypted Vault Entries (").append(unlocked.size()).append(") ---\n");
            for (String s : unlocked.listServices()) {
                PasswordVault.Credential c = unlocked.get(s).orElseThrow();
                report.append("  * ").append(c.service())
                        .append(" | user=").append(c.username())
                        .append(" | secret=").append(c.secret()).append('\n');
            }

            StringBuilder resp = new StringBuilder();
            resp.append("{\"ok\":true");
            resp.append(",\"entry_count\":").append(unlocked.size());
            resp.append(",\"vault_bytes\":").append(workingBlob.length);
            resp.append(",\"kdf_iters\":").append(unlocked.kdfIterations());
            resp.append(",\"report\":");
            appendJsonString(report.toString().trim(), resp);
            resp.append("}");
            return resp.toString();
        } catch (VaultException ex) {
            StringBuilder resp = new StringBuilder();
            resp.append("{\"ok\":false,\"error\":");
            appendJsonString(ex.getMessage(), resp);
            resp.append("}");
            return resp.toString();
        }
    }

    public static String runCliDemo() {
        PasswordVault v = new PasswordVault(4096, null);
        v.put("cloudflare-dns", "jinto@jmjlabs.io", v.generateSecret(24), "Zone API key");
        byte[] blob = v.seal("master-2026".toCharArray());
        PasswordVault reopened = PasswordVault.open(blob, "master-2026".toCharArray(), null);

        return "=== sec-password-manager PBKDF2-SHA256 & ChaCha20-HMAC-SHA256 AEAD Vault ===\n\n"
                + "Sealed JMPM Envelope : " + blob.length + " bytes\n"
                + "Unlocked Services    : " + reopened.listServices() + "\n"
                + "Generated Secret Len : " + reopened.get("cloudflare-dns").orElseThrow().secret().length() + " chars\n";
    }

    private static String extractJsonString(String json, String key, String fallback) {
        if (json == null) {
            return fallback;
        }
        String needle = "\"" + key + "\"";
        int kPos = json.indexOf(needle);
        if (kPos < 0) {
            return fallback;
        }
        int colon = json.indexOf(':', kPos + needle.length());
        if (colon < 0) {
            return fallback;
        }
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) {
            i++;
        }
        if (i >= json.length() || json.charAt(i) != '"') {
            return fallback;
        }
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < json.length()) {
            char c = json.charAt(i++);
            if (c == '"') {
                return sb.toString();
            }
            if (c == '\\' && i < json.length()) {
                char esc = json.charAt(i++);
                switch (esc) {
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    default -> sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        return fallback;
    }

    private static void appendJsonString(String s, StringBuilder sb) {
        sb.append('"');
        if (s != null) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> sb.append(c);
                }
            }
        }
        sb.append('"');
    }
}
