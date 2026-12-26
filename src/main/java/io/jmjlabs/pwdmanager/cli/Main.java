package io.jmjlabs.pwdmanager.cli;

import io.jmjlabs.pwdmanager.PasswordVault;
import io.jmjlabs.pwdmanager.VaultException;
import io.jmjlabs.pwdmanager.demo.DemoEngine;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.function.IntFunction;

public final class Main {
    private static final SecureRandom CSPRNG = new SecureRandom();
    private static final IntFunction<byte[]> JVM_RNG = len -> {
        byte[] b = new byte[len];
        CSPRNG.nextBytes(b);
        return b;
    };

    private Main() {}

    public static void main(String[] args) {
        if (args.length == 0) {
            printUsage();
            System.exit(2);
        }
        if ("--demo".equals(args[0]) || "-demo".equals(args[0])) {
            System.out.print(DemoEngine.runCliDemo());
            return;
        }

        Path vaultPath = Path.of("vault.jmpm");
        String master = System.getenv("VAULT_MASTER_KEY");
        int idx = 0;
        while (idx < args.length && args[idx].startsWith("-")) {
            switch (args[idx]) {
                case "-f", "--file" -> {
                    vaultPath = Path.of(args[++idx]);
                    idx++;
                }
                case "-m", "--master" -> {
                    master = args[++idx];
                    idx++;
                }
                default -> {
                    printUsage();
                    System.exit(2);
                }
            }
        }

        if (idx >= args.length || master == null || master.isEmpty()) {
            printUsage();
            System.exit(2);
            return;
        }

        String cmd = args[idx];
        try {
            switch (cmd) {
                case "init" -> {
                    PasswordVault v = new PasswordVault(100_000, JVM_RNG);
                    Files.write(vaultPath, v.seal(master.toCharArray()));
                    System.out.println("Initialized AEAD vault at " + vaultPath);
                }
                case "put" -> {
                    PasswordVault v = PasswordVault.open(Files.readAllBytes(vaultPath), master.toCharArray(), JVM_RNG);
                    String secret = idx + 3 < args.length ? args[idx + 3] : v.generateSecret(24);
                    v.put(args[idx + 1], args[idx + 2], secret, "");
                    Files.write(vaultPath, v.seal(master.toCharArray()));
                    System.out.println("Stored credential for " + args[idx + 1]);
                }
                case "get" -> {
                    PasswordVault v = PasswordVault.open(Files.readAllBytes(vaultPath), master.toCharArray(), JVM_RNG);
                    var cred = v.get(args[idx + 1]);
                    if (cred.isEmpty()) {
                        System.exit(1);
                    }
                    System.out.println(cred.get().username() + "\t" + cred.get().secret());
                }
                case "list" -> {
                    PasswordVault v = PasswordVault.open(Files.readAllBytes(vaultPath), master.toCharArray(), JVM_RNG);
                    v.listServices().forEach(System.out::println);
                }
                default -> {
                    printUsage();
                    System.exit(2);
                }
            }
        } catch (VaultException | IOException ex) {
            System.err.println("sec-password-manager: " + ex.getMessage());
            System.exit(1);
        }
    }

    private static void printUsage() {
        System.err.println("usage: sec-password-manager [-f vault.jmpm] -m <master> <init | put svc user [secret] | get svc | list>");
    }
}
