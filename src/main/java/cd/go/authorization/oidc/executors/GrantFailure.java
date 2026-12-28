package cd.go.authorization.oidc.executors;

/** Only these fixed codes may be exposed in server logs. */
public final class GrantFailure extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;
    public enum Reason { GRANT_NOT_FOUND, LOGIN_MISSING_REFRESH_TOKEN, GRANT_SUBJECT_MISMATCH }
    private final Reason reason;

    GrantFailure(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() { return reason; }
}
