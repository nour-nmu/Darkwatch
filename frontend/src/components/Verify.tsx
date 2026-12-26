import { useState } from "react";
import { api, type Website } from "../api/client";
import { useAction } from "../hooks";
import { Problem } from "./ui";

function Copy({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () =>
    void navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  return (
    <span className="copy">
      <code>{text}</code>
      <button type="button" className="link" onClick={copy}>
        {copied ? "Copied" : "Copy"}
      </button>
    </span>
  );
}

export function Verify({ website, onVerified }: { website: Website; onVerified: () => void }) {
  const { busy, error, run } = useAction();
  const { token, file_url, dns_name } = website.verification;
  const check = () =>
    run(async () => {
      await api.verify(website.id);
      onVerified();
    });
  return (
    <section className="verify">
      <h3>Prove that this is your website</h3>
      <p>Put this code in one of the two places, then check it. Scanning starts only after that.</p>
      <Copy text={token} />
      <dl>
        <dt>As a text file at</dt>
        <dd>
          <Copy text={file_url} />
        </dd>
        <dt>Or as a DNS TXT record named</dt>
        <dd>
          <Copy text={dns_name} />
        </dd>
      </dl>
      <button className="button" onClick={check} disabled={busy}>
        {busy ? "Checking" : "Check the code"}
      </button>
      <Problem>{error}</Problem>
    </section>
  );
}
