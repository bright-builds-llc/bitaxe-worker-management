import { requireValue, type Store } from "./store";

export type TrialPhase = "signup" | "renewal" | "drain";
export type TrialPolicy = { phase: () => TrialPhase; signupSecret: string };

/** A trial admits a single signup reference and never controls a device. */
export function authorizeTrialPost(store: Store, path: string, body: Record<string, unknown>) {
  const trial = store.settings.maybeTrial;
  if (!trial) return;
  const phase = trial.phase();
  switch (path) {
    case "/api/internal/grants":
      // The authentication boundary in acceptGrant also enforces the single reference.
      return;
    case "/api/signup/challenge":
    case "/api/signup/unlock":
    case "/api/signup/email":
    case "/api/signup/verify":
      requireValue(phase === "signup", "Signup phase ended", 403);
      return;
    case "/api/passkey/begin":
    case "/api/passkey/finish":
      requireValue(body.enroll !== true || phase === "signup", "Enrollment unavailable", 403);
      return;
    case "/api/internal/renewals":
    case "/api/renewals/status":
      requireValue(phase !== "signup", "Renewal phase unavailable", 403);
      return;
    case "/api/renewals":
      requireValue(phase === "renewal", "Renewal starts are closed", 503);
      return;
    case "/api/logout":
      return;
    default:
      requireValue(false, "Work-only trial", 403);
  }
}
