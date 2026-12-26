package io.jmjlabs.pwdmanager;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.IntFunction;

public final class PasswordVault {
    // Binary JMPM envelope:
    // [0..3]   Magic "JMPM"
    // [4]      Version (0x01)
    // [5..8]   PBKDF2 Iterations (big-endian int32)
    // [9..24]  16-byte random salt
    // [25..36] 12-byte random AEAD nonce
    // [37..]   AEAD(key=PBKDF2(master, salt, iters), aad=header[0..36], plaintext=entries)
    private static final byte[] MAGIC = {'J', 'M', 'P', 'M'};
    private static final byte VERSION = 1;
    private static final String CHARSET_GEN =
            "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+";

    public record Credential(String service, String username, String secret, String notes) {}

    private final Map<String, Credential> entries = new LinkedHashMap<>();
    private final IntFunction<byte[]> randomBytes;
    private int kdfIterations;

    public PasswordVault(int kdfIterations, IntFunction<byte[]> randomBytes) {
        this.kdfIterations = Math.max(1000, kdfIterations);
        this.randomBytes = randomBytes != null ? randomBytes : PasswordVault::chachaDrbgBytes;
    }

    public void put(String service, String username, String secret, String notes) {
        if (service == null || service.trim().isEmpty()) {
            throw new VaultException("Service identifier cannot be empty");
        }
        String key = service.trim();
        entries.put(key, new Credential(key, safe(username), safe(secret), safe(notes)));
    }

    public Optional<Credential> get(String service) {
        return Optional.ofNullable(entries.get(service));
    }

    public boolean remove(String service) {
        return entries.remove(service) != null;
    }

    public List<String> listServices() {
        List<String> keys = new ArrayList<>(entries.keySet());
        Collections.sort(keys);
        return keys;
    }

    public int size() {
        return entries.size();
    }

    public int kdfIterations() {
        return kdfIterations;
    }

    public void setKdfIterations(int iters) {
        this.kdfIterations = Math.max(1000, iters);
    }

    public String generateSecret(int length) {
        int len = Math.max(12, Math.min(128, length));
        byte[] rnd = randomBytes.apply(len * 2);
        StringBuilder sb = new StringBuilder(len);
        int cursor = 0;
        while (sb.length() < len) {
            if (cursor >= rnd.length) {
                rnd = randomBytes.apply(len * 2);
                cursor = 0;
            }
            int v = rnd[cursor++] & 0xFF;
            int limit = (256 / CHARSET_GEN.length()) * CHARSET_GEN.length();
            if (v < limit) {
                sb.append(CHARSET_GEN.charAt(v % CHARSET_GEN.length()));
            }
        }
        return sb.toString();
    }

    public byte[] seal(char[] masterPassphrase) {
        if (masterPassphrase == null || masterPassphrase.length == 0) {
            throw new VaultException("Master passphrase cannot be empty");
        }
        byte[] salt = randomBytes.apply(16);
        byte[] nonce = randomBytes.apply(12);
        byte[] header = new byte[37];
        System.arraycopy(MAGIC, 0, header, 0, 4);
        header[4] = VERSION;
        putBe32(header, 5, kdfIterations);
        System.arraycopy(salt, 0, header, 9, 16);
        System.arraycopy(nonce, 0, header, 25, 12);

        byte[] key = CryptoCore.pbkdf2HmacSha256(masterPassphrase, salt, kdfIterations, 32);
        byte[] plain = serializeEntries();
        byte[] ctAndTag = CryptoCore.aeadSeal(key, nonce, header, plain);
        Arrays.fill(key, (byte) 0);
        Arrays.fill(plain, (byte) 0);

        byte[] archive = new byte[header.length + ctAndTag.length];
        System.arraycopy(header, 0, archive, 0, header.length);
        System.arraycopy(ctAndTag, 0, archive, header.length, ctAndTag.length);
        return archive;
    }

    public static PasswordVault open(byte[] archive, char[] masterPassphrase, IntFunction<byte[]> rng) {
        if (archive == null || archive.length < 37 + 32) {
            throw new VaultException("Truncated JMPM vault envelope");
        }
        for (int i = 0; i < 4; i++) {
            if (archive[i] != MAGIC[i]) {
                throw new VaultException("Invalid vault header magic (expected 'JMPM')");
            }
        }
        if (archive[4] != VERSION) {
            throw new VaultException("Unsupported vault format version: " + archive[4]);
        }
        int iters = getBe32(archive, 5);
        if (iters < 1000 || iters > 5_000_000) {
            throw new VaultException("Invalid KDF iteration count in vault header");
        }

        byte[] header = Arrays.copyOfRange(archive, 0, 37);
        byte[] salt = Arrays.copyOfRange(archive, 9, 25);
        byte[] nonce = Arrays.copyOfRange(archive, 25, 37);
        byte[] sealedBody = Arrays.copyOfRange(archive, 37, archive.length);

        byte[] key = CryptoCore.pbkdf2HmacSha256(masterPassphrase, salt, iters, 32);
        byte[] plain;
        try {
            plain = CryptoCore.aeadOpen(key, nonce, header, sealedBody);
        } catch (SecurityException ex) {
            throw new VaultException("Vault unlock failed: invalid master passphrase or tampered integrity tag", ex);
        } finally {
            Arrays.fill(key, (byte) 0);
        }

        PasswordVault v = new PasswordVault(iters, rng);
        v.deserializeEntries(plain);
        Arrays.fill(plain, (byte) 0);
        return v;
    }

    private byte[] serializeEntries() {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        writeLengthPrefixed(bos, Integer.toString(entries.size()));
        for (Credential c : entries.values()) {
            writeLengthPrefixed(bos, c.service());
            writeLengthPrefixed(bos, c.username());
            writeLengthPrefixed(bos, c.secret());
            writeLengthPrefixed(bos, c.notes());
        }
        return bos.toByteArray();
    }

    private void deserializeEntries(byte[] raw) {
        int[] cursor = {0};
        int count = Integer.parseInt(readLengthPrefixed(raw, cursor));
        for (int i = 0; i < count; i++) {
            String svc = readLengthPrefixed(raw, cursor);
            String usr = readLengthPrefixed(raw, cursor);
            String sec = readLengthPrefixed(raw, cursor);
            String nts = readLengthPrefixed(raw, cursor);
            entries.put(svc, new Credential(svc, usr, sec, nts));
        }
    }

    private static void writeLengthPrefixed(ByteArrayOutputStream bos, String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        byte[] len = new byte[4];
        putBe32(len, 0, b.length);
        bos.write(len, 0, 4);
        bos.write(b, 0, b.length);
    }

    private static String readLengthPrefixed(byte[] src, int[] cursor) {
        int pos = cursor[0];
        if (pos + 4 > src.length) {
            throw new VaultException("Corrupt decrypted vault record framing");
        }
        int len = getBe32(src, pos);
        if (len < 0 || pos + 4 + len > src.length) {
            throw new VaultException("Corrupt decrypted vault field length");
        }
        String s = new String(src, pos + 4, len, StandardCharsets.UTF_8);
        cursor[0] = pos + 4 + len;
        return s;
    }

    private static long drbgCounter = 1L;

    public static synchronized byte[] chachaDrbgBytes(int len) {
        String seedMaterial = System.currentTimeMillis() + ":" + System.nanoTime() + ":" + (drbgCounter++);
        byte[] key = CryptoCore.sha256(seedMaterial.getBytes(StandardCharsets.UTF_8));
        byte[] nonce = new byte[12];
        putBe32(nonce, 8, (int) drbgCounter);
        return CryptoCore.chacha20Xor(key, 1, nonce, new byte[len]);
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static void putBe32(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24);
        b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8);
        b[off + 3] = (byte) v;
    }

    private static int getBe32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }
}
