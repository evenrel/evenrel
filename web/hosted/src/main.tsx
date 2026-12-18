import { Button } from "@base-ui/react/button";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type SubmitEvent } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes, useParams } from "react-router";
import { authenticate, continueUpstream, decide, finishProvider, identify, providers, register, requestPasskey, startInteraction, startProvider, startUpstream, supportsPasskeys, verifyEmail, type Decision, type Interaction, type SignInMethod } from "./authorization";
import "./styles.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false },
  },
});

// Size the surrounding panel from the live step. Never keep an outgoing
// password form or a snapshot of its fields around for a crossfade.
function followStepSize(step: HTMLDivElement | null) {
  const panel = step?.parentElement;
  if (!step || !panel || !window.ResizeObserver || !panel.animate) return;
  const motion = matchMedia("(prefers-reduced-motion: no-preference) and (width > 30rem)");
  let height = step.offsetHeight;
  let resize: Animation | undefined;
  const cancel = () => resize?.cancel();
  const revealControl = (event: FocusEvent) => {
    if (event.target instanceof HTMLElement && event.target.tabIndex >= 0) cancel();
  };
  const observer = new ResizeObserver(() => {
    const next = step.offsetHeight;
    if (next === height) return;
    const from = resize?.playState === "running" ? panel.offsetHeight : panel.offsetHeight + height - next;
    height = next;
    cancel();
    if (!motion.matches || from === panel.offsetHeight) return;
    resize = panel.animate([
      { height: from + "px", overflow: "clip" },
      { height: panel.offsetHeight + "px", overflow: "clip" },
    ], { duration: 200, easing: "cubic-bezier(.2, .7, .2, 1)" });
  });
  observer.observe(step);
  step.addEventListener("focusin", revealControl);
  motion.addEventListener("change", cancel);
  return () => {
    observer.disconnect();
    step.removeEventListener("focusin", revealControl);
    motion.removeEventListener("change", cancel);
    cancel();
  };
}

function AuthorizationPage() {
  const request = useQuery({
    queryKey: ["authorize", window.location.search],
    queryFn: () => startInteraction(new URLSearchParams(window.location.search)),
    staleTime: Infinity,
  });
  if (request.error) return <SignInFailure message={request.error.message} />;
  if (!request.data) return <h1 role="status">Preparing sign-in…</h1>;
  return <SignIn initial={request.data} />;
}

function UpstreamPage() {
  const { provider } = useParams();
  const request = useQuery({
    queryKey: ["upstream", provider],
    queryFn: () => provider ? finishProvider(provider) : continueUpstream(),
    staleTime: Infinity,
  });
  if (request.error) return <SignInFailure message={request.error.message} />;
  if (!request.data) return <h1 role="status">Completing sign-in…</h1>;
  return <SignIn initial={request.data} />;
}

function SignInFailure({ message }: { message: string }) {
  return (
    <>
      <h1>Sign-in unavailable</h1>
      <p role="alert">{message}</p>
    </>
  );
}

function SignIn({ initial }: { initial: Interaction }) {
  const [interaction, setInteraction] = useState(initial);
  const { id, client_name: clientName, next_step: step } = interaction;
  const showProviders = step === "identify" && !interaction.requires_auth_time;
  const methods = useQuery({ queryKey: ["providers"], queryFn: providers, enabled: showProviders });
  const [opening, setOpening] = useState<string>();
  const [registrationStep, setRegistrationStep] = useState<"register" | "verify">();
  const [registrationEmail, setRegistrationEmail] = useState("");
  const [emailVerified, setEmailVerified] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), [step, registrationStep]);
  const [pending, setPending] = useState(false);
  const [method, setMethod] = useState<SignInMethod>("password");
  const [passkeyEmail, setPasskeyEmail] = useState("");
  const [passkeyPrompt, setPasskeyPrompt] = useState<AbortController>();
  const [error, setError] = useState<string>();

  async function run(action: () => Promise<void>, returning = false) {
    if (pending) return;
    setPending(true);
    setError(undefined);
    try {
      await action();
      if (!returning) setPending(false);
    } catch (failure) {
      setOpening(undefined);
      setError(failure instanceof Error ? failure.message : "Sign-in could not continue.");
      setPending(false);
    }
  }

  function showRegistration(next?: "register" | "verify") {
    setError(undefined);
    setEmailVerified(false);
    setRegistrationStep(next);
  }

  if (registrationStep) {
    const creating = registrationStep === "register";
    const submitLabel = creating ? "Create account" : "Verify email";
    const pendingLabel = creating ? "Creating account…" : "Verifying…";

    function onSubmitRegistration(event: SubmitEvent<HTMLFormElement>) {
      event.preventDefault();
      if (pending) return;
      const form = event.currentTarget;
      const fields = new FormData(form);
      if (creating) {
        const email = String(fields.get("email") ?? "").trim();
        const password = String(fields.get("password") ?? "");
        setRegistrationEmail(email);
        (form.elements.namedItem("password") as HTMLInputElement).value = "";
        void run(async () => {
          await register(email, password);
          setRegistrationStep("verify");
        });
        return;
      }
      const token = String(fields.get("token") ?? "").trim();
      form.reset();
      void run(async () => {
        await verifyEmail(token);
        setRegistrationStep(undefined);
        setEmailVerified(true);
      });
    }

    return (
      <>
        <h1 tabIndex={-1} ref={heading}>{creating ? "Create an account" : "Verify your email"}</h1>
        {creating ? (
          <p>Create an EvenRel account to continue to <strong>{clientName}</strong>.</p>
        ) : registrationEmail ? (
          <p>Enter the code sent to <strong>{registrationEmail}</strong>.</p>
        ) : (
          <p>Enter the code from your EvenRel verification email.</p>
        )}
        <form key={registrationStep} method="post" onSubmit={onSubmitRegistration} aria-busy={pending}>
          {creating ? (
            <>
              <label htmlFor="registration-email">Email address</label>
              <input id="registration-email" type="email" name="email" autoComplete="username" maxLength={320}
                defaultValue={registrationEmail} required disabled={pending} />
              <label htmlFor="registration-password">Password</label>
              <input id="registration-password" type="password" name="password" autoComplete="new-password"
                required disabled={pending} />
            </>
          ) : (
            <>
              <label htmlFor="email-verification-code">Email verification code</label>
              <input id="email-verification-code" name="token" autoCapitalize="none" spellCheck={false}
                autoComplete="one-time-code" required disabled={pending} />
            </>
          )}
          {error && <p className="error" role="alert">{error}</p>}
          <Button type="submit" className="button" disabled={pending}>
            {pending ? pendingLabel : submitLabel}
          </Button>
          {creating && (
            <Button type="button" className="change-email" disabled={pending} onClick={() => showRegistration("verify")}>
              I have a verification code
            </Button>
          )}
          <Button type="button" className="change-email" disabled={pending} onClick={() => showRegistration()}>
            Back to sign in
          </Button>
        </form>
      </>
    );
  }

  const giveConsent = (decision: Decision) => void run(() => decide(id, decision), true);

  if (step === "consent") {
    const createsWorkspace = interaction.scopes?.includes("workspace_bootstrap");
    return (
      <>
        <h1 tabIndex={-1} ref={heading}>Allow sign-in?</h1>
        <p><strong>{clientName}</strong> is requesting these permissions.</p>
        {interaction.signed_in_email && <p className="account">Signed in as <strong>{interaction.signed_in_email}</strong></p>}
        <ul className="scope-list">
          <li>Your account identifier</li>
          {interaction.scopes?.includes("email") && <li>Your email address and verification status</li>}
          {interaction.scopes?.includes("profile") && <li>Your name and profile picture</li>}
          {createsWorkspace && <li>Create a separate workspace for you</li>}
        </ul>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="actions" aria-busy={pending}>
          <Button type="button" className="button button--secondary" disabled={pending} onClick={() => giveConsent("deny")}>Deny</Button>
          <Button type="button" className="button" disabled={pending} onClick={() => giveConsent("approve")}>
            {pending ? "Returning to application…" : createsWorkspace ? "Allow sign-in and workspace creation" : "Allow sign-in"}
          </Button>
        </div>
      </>
    );
  }

  async function beginSignIn(email: string, selected: SignInMethod) {
    setMethod(selected);
    // A browser interaction binds one attempt. Never replay an assertion or switch methods on that attempt.
    const current = step === "passkey" ? await startInteraction(new URLSearchParams(window.location.search)) : interaction;
    const next = await identify(current.id, email, selected);
    if (startUpstream(next)) return;
    setInteraction(next);
    if (next.next_step !== "passkey") return;
    setPasskeyEmail(email);
    const prompt = new AbortController();
    setPasskeyPrompt(prompt);
    const assertion = await requestPasskey(next, prompt.signal).finally(() => setPasskeyPrompt(undefined));
    setInteraction(await authenticate(next.id, assertion));
  }

  if (step === "passkey") {
    return (
      <>
        <h1 tabIndex={-1} ref={heading}>Use your passkey</h1>
        <p>Sign in as <strong>{passkeyEmail}</strong> to continue to <strong>{clientName}</strong>.</p>
        <div className="passkey-actions">
          {passkeyPrompt ? (
            <>
              <p role="status">Follow the prompt on your device.</p>
              <Button type="button" className="button button--secondary" onClick={() => passkeyPrompt.abort()}>
                Cancel
              </Button>
            </>
          ) : pending ? (
            <p role="status">Checking…</p>
          ) : (
            <>
              {error && <p className="error" role="alert">{error}</p>}
              <Button type="button" className="button" onClick={() => void run(() => beginSignIn(passkeyEmail, "passkey"))}>
                Try passkey again
              </Button>
              <Button type="button" className="button button--secondary" onClick={() => void run(() => beginSignIn(passkeyEmail, "password"))}>
                Use password instead
              </Button>
              <Button type="button" className="change-email" onClick={() => window.location.reload()}>
                Use a different email
              </Button>
            </>
          )}
        </div>
      </>
    );
  }

  if (step !== "identify" && step !== "password" && step !== "totp") {
    return (
      <>
        <h1 tabIndex={-1} ref={heading}>Another sign-in method is required</h1>
        <p>Return to <strong>{clientName}</strong> and use the sign-in method provided by your organization.</p>
      </>
    );
  }

  const { label, ...field } = {
    identify: { label: "Email address", type: "email", autoComplete: "username", maxLength: 320 },
    password: { label: "Password", type: "password", autoComplete: "current-password" },
    totp: { label: "Verification code", type: "text", autoComplete: "one-time-code", maxLength: 12 },
  }[step];

  function onSubmit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const fields = new FormData(form, event.nativeEvent.submitter);
    const value = fields.get("value");
    if (typeof value === "string" && value) {
      if (step === "identify") {
        const selected = fields.get("method");
        void run(() => beginSignIn(value.trim(), selected === "sso" || selected === "passkey" ? selected : "password"));
        return;
      }
      form.reset();
      void run(async () => {
        setInteraction(await authenticate(id, step === "password" ? { password: value } : { mfa_code: value }));
      });
    }
  }

  const checking = pending && step === "identify" ? method : undefined;
  return (
    <>
      <h1 tabIndex={-1} ref={heading}>{step === "totp" ? "Verify it’s you" : "Sign in"}</h1>
      <p>{step === "totp" ? "Enter your six-digit authenticator code or a backup code." : <>Continue to <strong>{clientName}</strong>.</>}</p>
      <form key={step} onSubmit={onSubmit} aria-busy={pending}>
        {step === "identify" && emailVerified && <p role="status">Email verified. Sign in to continue.</p>}
        <label htmlFor={step}>{label}</label>
        <input id={step} name="value" defaultValue={step === "identify" ? registrationEmail : undefined}
          required disabled={pending} {...field} />
        {error && <p className="error" role="alert">{error}</p>}
        <Button type="submit" className="button" disabled={pending}>
          {pending && !opening && (!checking || checking === "password") ? "Checking…" : step === "totp" ? "Verify code" : "Continue"}
        </Button>
        {step === "identify" && (
          <Button type="submit" name="method" value="sso" className="button button--secondary" disabled={pending}>
            {checking === "sso" ? "Checking…" : "Sign in with your organization"}
          </Button>
        )}
        {step === "identify" && supportsPasskeys() && (
          <Button type="submit" name="method" value="passkey" className="button button--secondary" disabled={pending}>
            {checking === "passkey" ? "Checking…" : "Sign in with a passkey"}
          </Button>
        )}
        {showProviders && methods.data?.map((method) => (
          <Button key={method.id} type="button" className="button button--secondary provider" disabled={pending}
            onClick={() => void run(async () => { setOpening(method.id); await startProvider(id, method.id); }, true)}>
            {opening === method.id ? "Opening " + method.name + "…" : "Continue with " + method.name}
          </Button>
        ))}
        {step === "identify" && interaction.registration_available && !emailVerified && (
          <Button type="button" className="change-email" disabled={pending} onClick={() => showRegistration("register")}>
            Create an account
          </Button>
        )}
        {step !== "identify" && (
          <Button type="button" className="change-email" disabled={pending} onClick={() => window.location.reload()}>
            Use a different email
          </Button>
        )}
      </form>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={queryClient}>
    <BrowserRouter>
      <main className="sign-in">
        <section className="sign-in__panel" aria-label="EvenRel sign-in">
          <p className="wordmark">
            <svg aria-hidden="true" viewBox="0 0 32 32" width="24" height="24" fill="currentColor">
              <path d="M2 24V15A13 13 0 0 1 15 2H24A10 10 0 0 1 14 12H12V14A10 10 0 0 1 2 24ZM30 8V17A13 13 0 0 1 17 30H8A10 10 0 0 1 18 20H20V18A10 10 0 0 1 30 8Z" />
            </svg>
            EvenRel
          </p>
          <div className="sign-in__step" ref={followStepSize}>
            <Routes>
              <Route path="/oauth/authorize" element={<AuthorizationPage />} />
              <Route path="/oidc/upstream" element={<UpstreamPage />} />
              <Route path="/oidc/providers/:provider/callback" element={<UpstreamPage />} />
              <Route path="*" element={<SignInFailure message="Open the application you want to use and start sign-in there." />} />
            </Routes>
          </div>
        </section>
      </main>
    </BrowserRouter>
  </QueryClientProvider>,
);
