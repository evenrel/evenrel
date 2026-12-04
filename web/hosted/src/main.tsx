import { Button } from "@base-ui/react/button";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type SubmitEvent } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import { authenticate, continueUpstream, decide, identify, startInteraction, startUpstream, type Decision, type Interaction } from "./authorization";
import "./styles.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false },
  },
});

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
  const request = useQuery({
    queryKey: ["upstream"],
    queryFn: continueUpstream,
    staleTime: Infinity,
  });
  if (request.error) return <SignInFailure message={request.error.message} />;
  if (!request.data) return <h1 role="status">Completing organization sign-in…</h1>;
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
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), [step]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();

  async function run(action: () => Promise<void>, returning = false) {
    if (pending) return;
    setPending(true);
    setError(undefined);
    try {
      await action();
      if (!returning) setPending(false);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Sign-in could not continue.");
      setPending(false);
    }
  }

  const giveConsent = (decision: Decision) => void run(() => decide(id, decision), true);

  if (step === "consent") {
    return (
      <>
        <h1 tabIndex={-1} ref={heading}>Allow sign-in?</h1>
        <p><strong>{clientName}</strong> is requesting access to your account information.</p>
        {interaction.signed_in_email && <p className="account">Signed in as <strong>{interaction.signed_in_email}</strong></p>}
        <ul className="scope-list">
          <li>Your account identifier</li>
          {interaction.scopes?.includes("email") && <li>Your email address and verification status</li>}
          {interaction.scopes?.includes("profile") && <li>Your name and profile picture</li>}
        </ul>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="actions">
          <Button type="button" className="button button--secondary" disabled={pending} onClick={() => giveConsent("deny")}>Deny</Button>
          <Button type="button" className="button" disabled={pending} onClick={() => giveConsent("approve")}>
            {pending ? "Returning to application…" : "Allow sign-in"}
          </Button>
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
    totp: { label: "Verification code", type: "text", autoComplete: "one-time-code", inputMode: "numeric" as const, pattern: "[0-9]{6}", maxLength: 6 },
  }[step];

  function onSubmit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const value = new FormData(form).get("value");
    if (typeof value === "string" && value) {
      if (step !== "identify") form.reset();
      void run(async () => {
        const next = step === "identify"
          ? await identify(id, value)
          : await authenticate(id, step === "password" ? { password: value } : { mfa_code: value });
        if (!startUpstream(next)) setInteraction(next);
      });
    }
  }

  return (
    <>
      <h1 tabIndex={-1} ref={heading}>{step === "totp" ? "Verify it’s you" : "Sign in"}</h1>
      <p>{step === "totp" ? "Enter the six-digit code from your authenticator app." : <>Continue to <strong>{clientName}</strong>.</>}</p>
      <form key={step} onSubmit={onSubmit}>
        <label htmlFor={step}>{label}</label>
        <input id={step} name="value" required disabled={pending} {...field} />
        {error && <p className="error" role="alert">{error}</p>}
        <Button type="submit" className="button" disabled={pending}>
          {pending ? "Checking…" : step === "totp" ? "Verify code" : "Continue"}
        </Button>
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
        <section className="sign-in__panel" aria-label="Plystra Auth sign-in">
          <p className="wordmark">Plystra Auth</p>
          <Routes>
            <Route path="/oauth/authorize" element={<AuthorizationPage />} />
            <Route path="/oidc/upstream" element={<UpstreamPage />} />
          </Routes>
        </section>
      </main>
    </BrowserRouter>
  </QueryClientProvider>,
);
