import { GitCompareArrows, Lock, Network } from "lucide-react";
import { useEffect, useState } from "react";
import { formatApiError } from "../../api/client";
import type { EstateAppLinkRecord } from "../../api/estate";
import { getAppEstateLink } from "../../api/estate";
import type { HybridDriftReport, RulePackPinRecord } from "../../api/projects";
import {
  getProjectRulePackPin,
  getVersionHybridDrift,
  updateProjectRulePackPin,
} from "../../api/projects";
import type { ReportBrandingPayload, SignedRulePackManifestRecord } from "../../api/settings";
import { getBrandingSettings, getSignedRulePackManifest } from "../../api/settings";
import { SeverityBadge } from "../../components/badges/RiskBadges";
import { Banner, ErrorState } from "../../components/feedback/Feedback";
import { Button } from "../../components/inputs/Controls";

export function HybridDriftAndEstatePanels({
  projectId,
  versionId,
}: {
  projectId: string;
  versionId: string | null;
}) {
  const [drift, setDrift] = useState<HybridDriftReport | null>(null);
  const [estateLink, setEstateLink] = useState<EstateAppLinkRecord | null>(null);

  useEffect(() => {
    let cancelled = false;
    const tasks: Array<Promise<unknown>> = [getAppEstateLink(projectId)];
    if (versionId) {
      tasks.push(getVersionHybridDrift(versionId));
    }
    void Promise.allSettled(tasks).then((results) => {
      if (cancelled) return;
      const estateRes = results[0];
      if (
        estateRes &&
        estateRes.status === "fulfilled" &&
        estateRes.value &&
        typeof (estateRes.value as EstateAppLinkRecord).linked === "boolean" &&
        (estateRes.value as EstateAppLinkRecord).linked
      ) {
        const val = estateRes.value as EstateAppLinkRecord;
        setEstateLink({
          ...val,
          controls_gaps: Array.isArray(val.controls_gaps) ? val.controls_gaps : [],
          inherited_threats: Array.isArray(val.inherited_threats) ? val.inherited_threats : [],
        });
      }
      const driftRes = results[1];
      if (
        driftRes &&
        driftRes.status === "fulfilled" &&
        driftRes.value &&
        typeof (driftRes.value as HybridDriftReport).drift_count === "number" &&
        Array.isArray((driftRes.value as HybridDriftReport).findings)
      ) {
        setDrift(driftRes.value as HybridDriftReport);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [projectId, versionId]);

  if (!drift && !(estateLink && estateLink.linked)) {
    return null;
  }

  return (
    <div className="grid gap-3 md:grid-cols-2">
      {drift ? (
        <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <GitCompareArrows size={14} className="text-ink-2" aria-hidden="true" />
              <h3 className="m-0 text-sm font-semibold text-ink">Hybrid design-vs-code drift</h3>
            </div>
            <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs text-ink">
              {String(drift.drift_count)} finding(s)
            </span>
          </div>
          {drift.drift_count === 0 ? (
            <p className="m-0 text-xs text-ink-2">
              Design artifacts and analyzed implementation currently reconcile cleanly.
            </p>
          ) : (
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {drift.findings.map((item) => (
                <li
                  key={item.finding_id}
                  className="flex flex-col gap-1 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle p-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={item.severity} />
                    <span className="tmp-mono-tabular text-ink-2">{item.category}</span>
                  </div>
                  <span className="text-ink">{item.summary}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : null}

      {estateLink && estateLink.linked ? (
        <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <Network size={14} className="text-ink-2" aria-hidden="true" />
              <h3 className="m-0 text-sm font-semibold text-ink">Linked IT Estate posture</h3>
            </div>
            <span className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs text-ink-2">
              Read-only reference
            </span>
          </div>
          <div className="text-xs text-ink">
            Estate: <span className="font-semibold">{estateLink.estate_project_name}</span> · Node:{" "}
            <span className="tmp-mono-tabular">{estateLink.estate_node_key}</span> · Exposure:{" "}
            <span className="tmp-mono-tabular">{estateLink.inherited_exposure ?? "unknown"}</span>
          </div>
          <div className="tmp-mono-tabular text-xs text-ink-2">
            {String(estateLink.inherited_path_count)} inherited attack path(s)
            {estateLink.controls_gaps.length > 0
              ? ` · Control gaps: ${estateLink.controls_gaps.join(", ")}`
              : ""}
          </div>
          <p className="m-0 text-xs text-ink-2">{estateLink.opaque_app_notice}</p>
        </div>
      ) : null}
    </div>
  );
}

export function ReportsBrandingAndPinPanel({
  projectId,
  canWrite,
}: {
  projectId: string;
  canWrite: boolean;
}) {
  const [branding, setBranding] = useState<ReportBrandingPayload | null>(null);
  const [pin, setPin] = useState<RulePackPinRecord | null>(null);
  const [manifest, setManifest] = useState<SignedRulePackManifestRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void Promise.allSettled([
      getBrandingSettings(),
      getProjectRulePackPin(projectId),
      getSignedRulePackManifest(),
    ]).then(([bRes, pRes, mRes]) => {
      if (cancelled) return;
      if (
        bRes.status === "fulfilled" &&
        typeof (bRes.value as Partial<ReportBrandingPayload>).organization_name === "string"
      ) {
        setBranding(bRes.value);
      }
      if (
        pRes.status === "fulfilled" &&
        typeof (pRes.value as Partial<RulePackPinRecord>).project_id === "string"
      ) {
        setPin(pRes.value);
      }
      if (
        mRes.status === "fulfilled" &&
        typeof (mRes.value as Partial<SignedRulePackManifestRecord>).combined_hash === "string" &&
        Array.isArray(mRes.value.packs)
      ) {
        setManifest(mRes.value);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  if (!branding && !pin && !manifest) {
    return null;
  }

  const handlePinToSigned = async () => {
    if (!manifest) return;
    setBusy(true);
    setNotice(null);
    setErrMsg(null);
    try {
      const packsMap: Record<string, string> = {};
      for (const p of manifest.packs) {
        packsMap[p.id] = p.version;
      }
      const saved = await updateProjectRulePackPin(projectId, {
        pinned_combined_hash: manifest.combined_hash,
        pinned_packs: packsMap,
      });
      setPin(saved);
      setNotice("Pinned rule manifest updated.");
    } catch (err) {
      setErrMsg(formatApiError(err, "Failed to update project rule-pack version pin."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3">
      {notice ? (
        <Banner variant="info" banner={{ type: "stale-snapshot", message: notice }} />
      ) : null}
      {errMsg ? <ErrorState message={errMsg} /> : null}

      <div className="grid gap-3 md:grid-cols-2">
        {branding ? (
          <div className="flex flex-col gap-1">
            <span className="text-xs font-medium text-ink-2">Active export template branding</span>
            <div className="text-sm font-semibold text-ink">
              {branding.report_title_prefix ? `${branding.report_title_prefix} ` : ""}
              {branding.organization_name}
            </div>
            <div className="text-xs text-ink-2">
              Classification: {branding.classification_label || "Default"} · Footer:{" "}
              {branding.footer_text || "Standard"}
            </div>
          </div>
        ) : null}

        {manifest ? (
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <Lock size={13} className="text-ink-2" aria-hidden="true" />
                <span className="text-xs font-medium text-ink-2">Rule-pack pin</span>
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={!canWrite || busy}
                onClick={() => void handlePinToSigned()}
              >
                Pin to current signed rules
              </Button>
            </div>
            <div className="tmp-mono-tabular text-xs text-ink">
              {pin?.pinned_combined_hash
                ? `Pinned hash: ${pin.pinned_combined_hash.slice(0, 16)}…`
                : `Unpinned (signed current: ${manifest.combined_hash.slice(0, 16)}…)`}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
