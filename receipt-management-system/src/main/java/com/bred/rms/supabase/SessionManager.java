package com.bred.rms.supabase;

import java.util.Optional;

/**
 * Holds the signed-in session and refreshes the access token shortly before it expires.
 * When a SessionStore is supplied, the refresh token is also saved so the user stays signed in across launches.
 */
public final class SessionManager {
    private final AuthClient auth;
    private final SessionStore store;
    private Session session;
    private Runnable onExpired;

    /** Creates a session manager that keeps the session in memory only. */
    public SessionManager(AuthClient auth) { this(auth, null); }

    /** Creates a session manager that also remembers the sign-in in store (may be null). */
    public SessionManager(AuthClient auth, SessionStore store) {
        this.auth = auth;
        this.store = store;
    }

    /** Stores the current authenticated session (and remembers it for the next launch). */
    public synchronized void set(Session s) {
        this.session = s;
        if (store != null && s != null) store.save(s.refreshToken());
    }

    /** Signs out for good: clears the session in memory and the remembered sign-in. */
    public synchronized void clear() {
        this.session = null;
        if (store != null) store.clear();
    }

    /** Drops the in-memory session but keeps the remembered sign-in (server just wasn't reachable). */
    public synchronized void suspend() { this.session = null; }

    /**
     * Tries to resume the remembered sign-in.
     * @return true when restored, false when nothing usable was remembered
     * @throws SupabaseException when the server couldn't be reached; the saved sign-in is kept
     */
    public synchronized boolean restore() throws SupabaseException {
        if (store == null) return false;
        String token = store.load().orElse(null);
        if (token == null) return false;
        try {
            set(auth.refresh(token));
            return true;
        } catch (SupabaseException e) {
            if (e.isNetworkError() || e.status() < 0) throw e;
            clear();            // server rejected the token
            return false;
        }
    }

    /** Returns the current session, or null when signed out. */
    public synchronized Optional<Session> current() { return Optional.ofNullable(session); }

    /** Registers a callback run (on whatever thread detected it) when the session can no longer be refreshed. */
    public synchronized void onExpired(Runnable callback) { this.onExpired = callback; }

    /** Forces a token refresh (used after the server answered 401). Failure means the user must sign in again. */
    public synchronized void forceRefresh() throws SupabaseException {
        if (session == null) throw new SupabaseException(401, "Not signed in.");
        refreshOrExpire();
    }

    /** @return a valid JWT, or null when nobody is signed in (anonymous/guest requests). */
    public synchronized String accessToken() throws SupabaseException {
        if (session == null) return null;
        if (session.expiresWithin(60)) refreshOrExpire();
        return session.accessToken();
    }

    /** Refreshes the token. A rejected refresh token ends the session; a network failure keeps it. */
    private void refreshOrExpire() throws SupabaseException {
        try {
            set(auth.refresh(session.refreshToken()));   // set() also saves the rotated token
        } catch (SupabaseException e) {
            if (e.isNetworkError() || e.status() < 0) throw e;
            clear();                                     // also deletes the saved token
            if (onExpired != null) onExpired.run();
            throw new SupabaseException(401, "Your session has expired.");
        }
    }
}