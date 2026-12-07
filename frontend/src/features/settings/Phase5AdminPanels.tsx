import { KeyRound, RefreshCw, Save, ShieldCheck } from "lucide-react";
import type { SyntheticEvent } from "react";
import { useEffect, useState } from "react";
import { formatApiError } from "../../api/client";
import type {
  ReportBrandingPayload,
  SignedRulePackManifestRecord,
  TenantKeyMetadataRecord,
  TenantOpsSummaryRecord,
} from "../../api/settings";
import {
  getBrandingSettings,
  getSignedRulePackManifest,
  getTenantOpsSummary,
  listTenantKeys,
  rotateTenantKey,
  updateBrandingSettings,
} from "../../api/settings";
import { Banner, Skeleton } from "../../components/feedback/Feedback";
import { Button, TextField } from "../../components/inputs/Controls";

const DEFAULT_BRANDING: ReportBrandingPayload = {
  organization_name: "Threat Modeling Platform",
  report_title_prefix: "",
  header_text: "",
  footer_text: "",
  classification_label: "",
  accent_color: "#1F4E79",
};

export function BrandingAndKeysTabPanel({
  onNotice,
  onError,
}: {
  onNotice: (msg: string) => void;
  onError: (msg: string) => void;
}) {
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [branding, setBranding] = useState<ReportBrandingPayload>(DEFAULT_BRANDING);
  const [manifest, setManifest] = useState<SignedRulePackManifestRecord | null>(null);
  const [keys, setKeys] = useState<TenantKeyMetadataRecord[]>([]);
  const [opsSummary, setOpsSummary] = useState<TenantOpsSummaryRecord | null>(null);

  useEffect(() => {
    let cancelled = false;
    void Promise.allSettled([
      getBrandingSettings(),
      getSignedRulePackManifest(),
      listTenantKeys(),
      getTenantOpsSummary(),
    ])
      .then(([bRes, mRes, kRes, oRes]) => {
        if (cancelled) return;
        if (
          bRes.status === "fulfilled" &&
          typeof (bRes.value as Partial<ReportBrandingPayload>).organization_name === "string"
        ) {
          setBranding(bRes.value);
        }
        if (
          mRes.status === "fulfilled" &&
          typeof (mRes.value as Partial<SignedRulePackManifestRecord>).combined_hash === "string" &&
          Array.isArray(mRes.value.packs)
        ) {
          setManifest(mRes.value);
        }
        if (kRes.status === "fulfilled" && Array.isArray(kRes.value.items)) {
          setKeys(kRes.value.items);
        }
        if (
          oRes.status === "fulfilled" &&
          typeof (oRes.value as Partial<TenantOpsSummaryRecord>).counts === "object"
        ) {
          setOpsSummary(oRes.value);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleSaveBranding = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setBusy(true);
    onError("");
    try {
      const saved = await updateBrandingSettings(branding);
      setBranding(saved);
      onNotice("Report branding updated.");
    } catch (err) {
      onError(formatApiError(err, "Failed to save report branding settings."));
    } finally {
      setBusy(false);
    }
  };

  const handleRotateKey = async () => {
    setBusy(true);
    onError("");
    try {
      const res = await rotateTenantKey();
      const [kRes, oRes] = await Promise.allSettled([listTenantKeys(), getTenantOpsSummary()]);
      if (kRes.status === "fulfilled") setKeys(kRes.value.items);
      if (oRes.status === "fulfilled") setOpsSummary(oRes.value);
      onNotice(
        `Rotated tenant DEK to v${String(res.new_key.key_version)} (${String(res.totp_secrets_rotated)} TOTP secret(s) upgraded).`,
      );
    } catch (err) {
      onError(formatApiError(err, "Failed to rotate per-tenant encryption key."));
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return <Skeleton rows={5} />;
  }

  return (
    <div className="flex flex-col gap-4">
      {opsSummary ? (
        <div className="grid gap-3 md:grid-cols-5">
          <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
            <div className="text-xs text-ink-2">Active DEK version</div>
            <div className="tmp-mono-tabular text-sm font-semibold text-ink">
              {opsSummary.active_key_version !== null
                ? `v${String(opsSummary.active_key_version)}`
                : "Not provisioned"}
            </div>
          </div>
          <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
            <div className="text-xs text-ink-2">Projects</div>
            <div className="tmp-mono-tabular text-sm font-semibold text-ink">
              {String(opsSummary.counts.projects ?? 0)}
            </div>
          </div>
          <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
            <div className="text-xs text-ink-2">Threats</div>
            <div className="tmp-mono-tabular text-sm font-semibold text-ink">
              {String(opsSummary.counts.threats ?? 0)}
            </div>
          </div>
          <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
            <div className="text-xs text-ink-2">Exports</div>
            <div className="tmp-mono-tabular text-sm font-semibold text-ink">
              {String(opsSummary.counts.exports ?? 0)}
            </div>
          </div>
          <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
            <div className="text-xs text-ink-2">Audit events</div>
            <div className="tmp-mono-tabular text-sm font-semibold text-ink">
              {String(opsSummary.counts.audit_log ?? 0)}
            </div>
          </div>
        </div>
      ) : null}

      <form
        onSubmit={(ev) => {
          void handleSaveBranding(ev);
        }}
        className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
      >
        <div>
          <h3 className="m-0 text-sm font-semibold text-ink">Report template branding</h3>
          <p className="m-0 mt-1 text-xs text-ink-2">
            Applied to Markdown, DOCX, and PDF exports while keeping Unconfirmed and Not Assessed safety notices immutable.
          </p>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <TextField
            label="Organization name"
            required
            value={branding.organization_name}
            onChange={(e) => {
              setBranding({ ...branding, organization_name: e.target.value });
            }}
          />
          <TextField
            label="Report title prefix"
            value={branding.report_title_prefix}
            onChange={(e) => {
              setBranding({ ...branding, report_title_prefix: e.target.value });
            }}
            placeholder="e.g. [INTERNAL]"
          />
          <TextField
            label="Classification label"
            value={branding.classification_label}
            onChange={(e) => {
              setBranding({ ...branding, classification_label: e.target.value });
            }}
            placeholder="e.g. CONFIDENTIAL"
          />
          <TextField
            label="Accent hex color"
            value={branding.accent_color}
            onChange={(e) => {
              setBranding({ ...branding, accent_color: e.target.value });
            }}
            placeholder="#1F4E79"
          />
          <TextField
            label="Header text"
            value={branding.header_text}
            onChange={(e) => {
              setBranding({ ...branding, header_text: e.target.value });
            }}
          />
          <TextField
            label="Footer text"
            value={branding.footer_text}
            onChange={(e) => {
              setBranding({ ...branding, footer_text: e.target.value });
            }}
          />
        </div>

        <div className="flex justify-end">
          <Button type="submit" variant="primary" disabled={busy}>
            <Save size={14} aria-hidden="true" />
            <span>Save branding</span>
          </Button>
        </div>
      </form>

      <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound size={15} className="text-ink-2" aria-hidden="true" />
            <h3 className="m-0 text-sm font-semibold text-ink">Per-tenant encryption keys (DEKs)</h3>
          </div>
          <Button variant="secondary" size="sm" disabled={busy} onClick={() => void handleRotateKey()}>
            <RefreshCw size={13} aria-hidden="true" />
            <span>Rotate tenant DEK</span>
          </Button>
        </div>

        <Banner
          variant="info"
          banner={{
            type: "stale-snapshot",
            message:
              "Rotation generates a fresh 256-bit DEK wrapped by the platform KEK, upgrades TOTP secrets online, and keeps retired key versions readable for historical ciphertexts.",
          }}
        />

        {keys.length === 0 ? (
          <p className="m-0 text-xs text-ink-2">
            No tenant key versions provisioned yet. Rotate DEK to provision v1 immediately.
          </p>
        ) : (
          <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                  <th scope="col" className="px-3 py-2">
                    Version
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Algorithm
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Fingerprint
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Status
                  </th>
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id} className="border-b border-rule last:border-b-0">
                    <td className="tmp-mono-tabular px-3 py-2 font-medium text-ink">
                      v{String(k.key_version)}
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">{k.algorithm}</td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {k.dek_fingerprint}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded-[var(--radius-badge)] border px-2 py-0.5 text-xs font-medium ${
                          k.status === "active"
                            ? "border-accent bg-accent-weak text-ink"
                            : "border-rule bg-surface-subtle text-ink-2"
                        }`}
                      >
                        {k.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {manifest ? (
        <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <div className="flex items-center gap-2">
            <ShieldCheck size={15} className="text-ink-2" aria-hidden="true" />
            <h3 className="m-0 text-sm font-semibold text-ink">Signed rule-pack manifest</h3>
          </div>
          <div className="tmp-mono-tabular text-xs text-ink-2">
            Algorithm: {manifest.algorithm} · Signer: {manifest.signer_id} · Combined SHA-256:{" "}
            {manifest.combined_hash.slice(0, 16)}…
          </div>
          <ul className="m-0 flex list-none flex-wrap gap-2 p-0">
            {manifest.packs.map((p) => (
              <li
                key={`${p.id}-${p.version}`}
                className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-1 text-xs text-ink"
              >
                {p.id}@{p.version} ({String(p.rule_count)} rules)
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
