import { useState, type FormEvent } from "react";
import { api, type Meta, type Website } from "../api/client";
import { useAction } from "../hooks";
import { Problem } from "./ui";

export function AddWebsite({
  labTargets,
  added,
  onAdded,
}: {
  labTargets: Meta["lab_targets"];
  added: Website[];
  onAdded: () => void;
}) {
  const [url, setUrl] = useState("");
  const [allowed, setAllowed] = useState(false);
  const { busy, error, run } = useAction();
  const unusedLabs = labTargets.filter((lab) => !added.some((w) => w.host === lab.key));

  const add = (address: string, permission: boolean) =>
    run(async () => {
      await api.addWebsite(address, permission);
      setUrl("");
      setAllowed(false);
      onAdded();
    });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void add(url, allowed);
  };

  return (
    <form className="panel add" onSubmit={submit}>
      <label htmlFor="address">Website address</label>
      <div className="add-row">
        <input
          id="address"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="www.example.com"
          autoComplete="off"
          spellCheck={false}
          required
        />
        <button className="button primary" disabled={busy || !allowed}>
          Add website
        </button>
      </div>
      <label className="check">
        <input type="checkbox" checked={allowed} onChange={(e) => setAllowed(e.target.checked)} />I
        own this website or have written permission to scan it
      </label>
      <Problem>{error}</Problem>
      {unusedLabs.length > 0 && (
        <div className="labs">
          <p>Practice websites, included with Dark Watch and outdated on purpose:</p>
          <ul>
            {unusedLabs.map(({ key, label }) => (
              <li key={key}>
                <button
                  type="button"
                  className="button small"
                  onClick={() => void add(key, true)}
                  disabled={busy}
                >
                  Add {key}
                </button>
                {label}
              </li>
            ))}
          </ul>
        </div>
      )}
    </form>
  );
}
