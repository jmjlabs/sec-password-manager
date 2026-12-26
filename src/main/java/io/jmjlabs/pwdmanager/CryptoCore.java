package io.jmjlabs.pwdmanager;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class CryptoCore {
    private static final int[] SHA256_K = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    private CryptoCore() {}

    public static byte[] sha256(byte[] message) {
        int msgLen = message.length;
        int numBlocks = ((msgLen + 8) >>> 6) + 1;
        int totalLen = numBlocks << 6;
        byte[] padded = new byte[totalLen];
        System.arraycopy(message, 0, padded, 0, msgLen);
        padded[msgLen] = (byte) 0x80;

        long bitLen = (long) msgLen << 3;
        for (int i = 0; i < 8; i++) {
            padded[totalLen - 1 - i] = (byte) (bitLen >>> (i * 8));
        }

        int h0 = 0x6a09e667;
        int h1 = 0xbb67ae85;
        int h2 = 0x3c6ef372;
        int h3 = 0xa54ff53a;
        int h4 = 0x510e527f;
        int h5 = 0x9b05688c;
        int h6 = 0x1f83d9ab;
        int h7 = 0x5be0cd19;
        int[] w = new int[64];

        for (int blk = 0; blk < numBlocks; blk++) {
            int base = blk << 6;
            for (int i = 0; i < 16; i++) {
                w[i] = getBe32(padded, base + (i << 2));
            }
            for (int i = 16; i < 64; i++) {
                int s0 = Integer.rotateRight(w[i - 15], 7) ^ Integer.rotateRight(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                int s1 = Integer.rotateRight(w[i - 2], 17) ^ Integer.rotateRight(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            int a = h0;
            int b = h1;
            int c = h2;
            int d = h3;
            int e = h4;
            int f = h5;
            int g = h6;
            int h = h7;

            for (int i = 0; i < 64; i++) {
                int s1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
                int ch = (e & f) ^ ((~e) & g);
                int temp1 = h + s1 + ch + SHA256_K[i] + w[i];
                int s0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
                int maj = (a & b) ^ (a & c) ^ (b & c);
                int temp2 = s0 + maj;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            h0 += a;
            h1 += b;
            h2 += c;
            h3 += d;
            h4 += e;
            h5 += f;
            h6 += g;
            h7 += h;
        }

        byte[] out = new byte[32];
        putBe32(out, 0, h0);
        putBe32(out, 4, h1);
        putBe32(out, 8, h2);
        putBe32(out, 12, h3);
        putBe32(out, 16, h4);
        putBe32(out, 20, h5);
        putBe32(out, 24, h6);
        putBe32(out, 28, h7);
        return out;
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        byte[] k = key.length > 64 ? sha256(key) : key;
        byte[] ipad = new byte[64];
        byte[] opad = new byte[64];
        Arrays.fill(ipad, (byte) 0x36);
        Arrays.fill(opad, (byte) 0x5c);
        for (int i = 0; i < k.length; i++) {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        byte[] innerIn = new byte[64 + data.length];
        System.arraycopy(ipad, 0, innerIn, 0, 64);
        System.arraycopy(data, 0, innerIn, 64, data.length);
        byte[] innerHash = sha256(innerIn);

        byte[] outerIn = new byte[64 + 32];
        System.arraycopy(opad, 0, outerIn, 0, 64);
        System.arraycopy(innerHash, 0, outerIn, 64, 32);
        return sha256(outerIn);
    }

    public static byte[] pbkdf2HmacSha256(char[] password, byte[] salt, int iterations, int keyBytes) {
        byte[] pwdBytes = new String(password).getBytes(StandardCharsets.UTF_8);
        int blocks = (keyBytes + 31) >>> 5;
        byte[] derived = new byte[blocks * 32];
        byte[] saltBlock = new byte[salt.length + 4];
        System.arraycopy(salt, 0, saltBlock, 0, salt.length);

        for (int b = 1; b <= blocks; b++) {
            putBe32(saltBlock, salt.length, b);
            byte[] u = hmacSha256(pwdBytes, saltBlock);
            byte[] t = u.clone();
            for (int iter = 1; iter < iterations; iter++) {
                u = hmacSha256(pwdBytes, u);
                for (int j = 0; j < 32; j++) {
                    t[j] ^= u[j];
                }
            }
            System.arraycopy(t, 0, derived, (b - 1) * 32, 32);
        }
        Arrays.fill(pwdBytes, (byte) 0);
        return Arrays.copyOf(derived, keyBytes);
    }

    // RFC 8439 ChaCha20 stream cipher + Encrypt-then-HMAC-SHA256 AEAD (using block-0 subkey).
    // Wire output: [ciphertext (N bytes)] || [32-byte authentication tag].
    public static byte[] aeadSeal(byte[] key32, byte[] nonce12, byte[] aad, byte[] plaintext) {
        if (key32.length != 32 || nonce12.length != 12) {
            throw new IllegalArgumentException("AEAD requires 32-byte key and 12-byte nonce");
        }
        byte[] block0 = chacha20Block(key32, 0, nonce12);
        byte[] macKey = Arrays.copyOf(block0, 32);
        byte[] ciphertext = chacha20Xor(key32, 1, nonce12, plaintext);
        byte[] tag = computeAuthTag(macKey, nonce12, aad, ciphertext);

        byte[] out = new byte[ciphertext.length + 32];
        System.arraycopy(ciphertext, 0, out, 0, ciphertext.length);
        System.arraycopy(tag, 0, out, ciphertext.length, 32);
        Arrays.fill(macKey, (byte) 0);
        return out;
    }

    public static byte[] aeadOpen(byte[] key32, byte[] nonce12, byte[] aad, byte[] sealed) {
        if (key32.length != 32 || nonce12.length != 12 || sealed == null || sealed.length < 32) {
            throw new IllegalArgumentException("Malformed AEAD ciphertext or key/nonce size");
        }
        int ctLen = sealed.length - 32;
        byte[] ciphertext = Arrays.copyOfRange(sealed, 0, ctLen);
        byte[] gotTag = Arrays.copyOfRange(sealed, ctLen, sealed.length);

        byte[] block0 = chacha20Block(key32, 0, nonce12);
        byte[] macKey = Arrays.copyOf(block0, 32);
        byte[] wantTag = computeAuthTag(macKey, nonce12, aad, ciphertext);
        Arrays.fill(macKey, (byte) 0);

        if (!constantTimeEquals(gotTag, wantTag)) {
            throw new SecurityException("AEAD authentication tag mismatch (wrong key or tampered ciphertext)");
        }
        return chacha20Xor(key32, 1, nonce12, ciphertext);
    }

    private static byte[] computeAuthTag(byte[] macKey, byte[] nonce12, byte[] aad, byte[] ct) {
        byte[] safeAad = aad == null ? new byte[0] : aad;
        byte[] msg = new byte[12 + 4 + safeAad.length + 4 + ct.length];
        int pos = 0;
        System.arraycopy(nonce12, 0, msg, pos, 12);
        pos += 12;
        putBe32(msg, pos, safeAad.length);
        pos += 4;
        System.arraycopy(safeAad, 0, msg, pos, safeAad.length);
        pos += safeAad.length;
        putBe32(msg, pos, ct.length);
        pos += 4;
        System.arraycopy(ct, 0, msg, pos, ct.length);
        return hmacSha256(macKey, msg);
    }

    public static byte[] chacha20Xor(byte[] key32, int initialCounter, byte[] nonce12, byte[] input) {
        byte[] out = new byte[input.length];
        int counter = initialCounter;
        for (int off = 0; off < input.length; off += 64) {
            byte[] ks = chacha20Block(key32, counter++, nonce12);
            int chunk = Math.min(64, input.length - off);
            for (int i = 0; i < chunk; i++) {
                out[off + i] = (byte) (input[off + i] ^ ks[i]);
            }
        }
        return out;
    }

    private static byte[] chacha20Block(byte[] key32, int counter, byte[] nonce12) {
        int[] st = new int[16];
        st[0] = 0x61707865;
        st[1] = 0x3320646e;
        st[2] = 0x79622d32;
        st[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            st[4 + i] = getLe32(key32, i * 4);
        }
        st[12] = counter;
        st[13] = getLe32(nonce12, 0);
        st[14] = getLe32(nonce12, 4);
        st[15] = getLe32(nonce12, 8);

        int[] w = st.clone();
        for (int round = 0; round < 10; round++) {
            quarterRound(w, 0, 4, 8, 12);
            quarterRound(w, 1, 5, 9, 13);
            quarterRound(w, 2, 6, 10, 14);
            quarterRound(w, 3, 7, 11, 15);
            quarterRound(w, 0, 5, 10, 15);
            quarterRound(w, 1, 6, 11, 12);
            quarterRound(w, 2, 7, 8, 13);
            quarterRound(w, 3, 4, 9, 14);
        }

        byte[] out = new byte[64];
        for (int i = 0; i < 16; i++) {
            putLe32(out, i * 4, w[i] + st[i]);
        }
        return out;
    }

    private static void quarterRound(int[] x, int a, int b, int c, int d) {
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }

    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= (a[i] ^ b[i]);
        }
        return diff == 0;
    }

    public static String toHex(byte[] data) {
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            out[i * 2] = Character.forDigit(v >>> 4, 16);
            out[i * 2 + 1] = Character.forDigit(v & 0x0F, 16);
        }
        return new String(out);
    }

    public static byte[] fromHex(String hex) {
        if (hex == null || (hex.length() & 1) != 0) {
            throw new IllegalArgumentException("Hex string must have even length");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex digit");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static int getBe32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static void putBe32(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24);
        b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8);
        b[off + 3] = (byte) v;
    }

    private static int getLe32(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    private static void putLe32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }
}
