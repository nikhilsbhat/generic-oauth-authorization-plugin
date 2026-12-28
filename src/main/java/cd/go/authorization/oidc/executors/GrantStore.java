package cd.go.authorization.oidc.executors;

import cd.go.authorization.oidc.models.OidcConfiguration;
import com.google.gson.Gson;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

/** Single-server grant store. The caller holds the corresponding stripe across token rotation. */
final class GrantStore {
    record Grant(String subject, String nonce, String refresh) {}
    private static final Gson JSON = new Gson();
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Path root;
    private final Object[] locks = new Object[128];

    GrantStore(Path root) {
        this.root = root;
        Arrays.setAll(locks, i -> new Object());
    }
    void verify() throws Exception {
        Files.createDirectories(root);
        if (Files.isSymbolicLink(root)) throw new IllegalArgumentException("Unsafe grant directory");
        Files.delete(Files.createTempFile(root, "check-", ".tmp"));
    }
    final class Slot {
        private final SecretKeySpec key;
        private final byte[] context;
        private final Path file;
        final Object lock;

        Slot(String id, OidcConfiguration config, String username) throws Exception {
            key = new SecretKeySpec(Base64.getDecoder().decode(config.get("PatEncryptionKey")), "AES");
            context = JSON.toJson(List.of("v1", id, config.get("IssuerUrl"), config.get("ClientId"),
                config.get("UsernameClaim"), username)).getBytes(StandardCharsets.UTF_8);
            // Key rotation selects a fresh namespace. Old grants stay unreadable until explicitly purged.
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(key.getEncoded());
            byte[] hash = digest.digest(context);
            file = root.resolve(HexFormat.of().formatHex(hash) + ".grant");
            lock = locks[hash[0] & 127];
        }
        private Cipher cipher(int mode, byte[] iv) throws Exception {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, key, new GCMParameterSpec(128, iv));
            cipher.updateAAD(context);
            return cipher;
        }
        Grant read() throws Exception {
            if (Files.notExists(file)) return null;
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 262144)
                throw new IllegalArgumentException("Invalid grant file");
            byte[] bytes = Files.readAllBytes(file);
            byte[] plain = cipher(Cipher.DECRYPT_MODE, Arrays.copyOf(bytes, 12)).doFinal(bytes, 12, bytes.length - 12);
            return Objects.requireNonNull(JSON.fromJson(new String(plain, StandardCharsets.UTF_8), Grant.class));
        }
        void save(Grant grant) throws Exception {
            byte[] iv = new byte[12];
            RANDOM.nextBytes(iv);
            byte[] encrypted = cipher(Cipher.ENCRYPT_MODE, iv).doFinal(JSON.toJson(grant).getBytes(StandardCharsets.UTF_8));
            if (encrypted.length + iv.length > 262144) throw new IllegalArgumentException("Grant too large");
            Files.createDirectories(root);
            if (Files.isSymbolicLink(root)) throw new IllegalArgumentException("Unsafe grant directory");
            Path temp = Files.createTempFile(root, "rotate-", ".tmp");
            try {
                try (var out = Files.newOutputStream(temp)) {
                    out.write(iv);
                    out.write(encrypted);
                }
                Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } finally { Files.deleteIfExists(temp); }
        }
    }
}
