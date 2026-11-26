package com.bred.rms.supabase;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;
import java.util.Properties;

public final class SessionStore {
    private final Path file;
    private final String projectUrl;

    public SessionStore(Path file, String projectUrl) {
        this.file = file;
        this.projectUrl = projectUrl;
    }

    /** <user home>/.bred/session.properties */
    public static SessionStore forProject(String projectUrl) {
        return new SessionStore(Path.of(System.getProperty("user.home"), ".bred", "session.properties"), projectUrl);
    }

    /** The saved refresh token for this project, if any. */
    public synchronized Optional<String> load() {
        if (!Files.isRegularFile(file)) return Optional.empty();
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            p.load(in);
        } catch (IOException e) {
            return Optional.empty();
        }
        String token = p.getProperty("refreshToken", "").trim();
        if (token.isEmpty() || !projectUrl.equals(p.getProperty("url"))) return Optional.empty();
        return Optional.of(token);
    }

    /** Never throws: failing to save only means signing in again next time. */
    public synchronized void save(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) return;
        Properties p = new Properties();
        p.setProperty("url", projectUrl);
        p.setProperty("refreshToken", refreshToken);
        try {
            Files.createDirectories(file.getParent());
            Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
            try (OutputStream out = Files.newOutputStream(tmp)) {
                p.store(out, "BRED saved sign-in. Delete this file to sign out on this computer.");
            }
            ownerOnly(tmp);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException | RuntimeException ignored) { }
    }

    public synchronized void clear() {
        try { Files.deleteIfExists(file); } catch (IOException ignored) { }
    }

    private static void ownerOnly(Path path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) { /* Windows */ }
    }
}