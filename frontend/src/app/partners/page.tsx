"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Check, Handshake, Plus, RefreshCw, ShieldAlert } from "lucide-react";

import { useOperatorAuth } from "@/components/AuthProvider";
import {
  ApiError,
  createPartnership,
  fetchPartnerships,
  updatePartnership,
} from "@/lib/api";
import type { PartnershipItem } from "@/lib/types";

const PARTNER_STATUSES = ["PROSPECT", "NDA_SIGNED", "ACTIVE", "PAUSED"];

export default function PartnershipsPage() {
  const { authVersion } = useOperatorAuth();
  const [partners, setPartners] = useState<PartnershipItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [companyName, setCompanyName] = useState("");
  const [canonicalDomain, setCanonicalDomain] = useState("");
  const [partnerType, setPartnerType] = useState("vCISO Consultancy");
  const [wholesaleRate, setWholesaleRate] = useState("350");
  const [ndaSigned, setNdaSigned] = useState(false);
  const [creating, setCreating] = useState(false);

  const loadPartners = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      setPartners(await fetchPartnerships());
    } catch (err) {
      setErrorMsg(
        err instanceof ApiError ? err.message : "Failed to load partnerships.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPartners();
  }, [loadPartners, authVersion]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!companyName.trim() || !canonicalDomain.trim()) return;
    setCreating(true);
    setErrorMsg(null);
    try {
      await createPartnership({
        company_name: companyName.trim(),
        canonical_domain: canonicalDomain.trim(),
        partner_type: partnerType.trim() || "vCISO Consultancy",
        wholesale_rate_usd: Number(wholesaleRate) || 350,
        nda_signed: ndaSigned,
      });
      setCompanyName("");
      setCanonicalDomain("");
      setWholesaleRate("350");
      setNdaSigned(false);
      await loadPartners();
    } catch (err) {
      setErrorMsg(
        err instanceof ApiError ? err.message : "Failed to add partnership.",
      );
    } finally {
      setCreating(false);
    }
  }

  async function handlePatch(
    partner: PartnershipItem,
    patch: Parameters<typeof updatePartnership>[1],
  ) {
    setBusyId(partner.id);
    setErrorMsg(null);
    try {
      await updatePartnership(partner.id, patch);
      await loadPartners();
    } catch (err) {
      setErrorMsg(
        err instanceof ApiError ? err.message : "Failed to update partnership.",
      );
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">
            Boutique Partnership Pipeline
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Force-multiplier vCISO, pentest, and AWS Select partners ($350–$400 wholesale NDA).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadPartners()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {errorMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      <form
        onSubmit={handleCreate}
        className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 md:grid-cols-6"
      >
        <input
          type="text"
          required
          value={companyName}
          onChange={(e) => setCompanyName(e.target.value)}
          placeholder="Partner Name"
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
        />
        <input
          type="text"
          required
          value={canonicalDomain}
          onChange={(e) => setCanonicalDomain(e.target.value)}
          placeholder="domain.io"
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
        />
        <input
          type="text"
          value={partnerType}
          onChange={(e) => setPartnerType(e.target.value)}
          placeholder="vCISO / Pentest / AWS"
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
        />
        <input
          type="number"
          min={0}
          step={25}
          value={wholesaleRate}
          onChange={(e) => setWholesaleRate(e.target.value)}
          placeholder="350"
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
        />
        <label className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={ndaSigned}
            onChange={(e) => setNdaSigned(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 text-emerald-500"
          />
          NDA Signed
        </label>
        <button
          type="submit"
          disabled={creating}
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
        >
          <Plus className="h-3.5 w-3.5" />
          Add Partner
        </button>
      </form>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 font-mono text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3">Partner</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Wholesale Rate</th>
                <th className="px-4 py-3">NDA</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Referrals</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center font-mono text-slate-500">
                    Loading partnerships...
                  </td>
                </tr>
              ) : partners.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                    No partners tracked yet. Add a boutique vCISO or pentest consultancy above.
                  </td>
                </tr>
              ) : (
                partners.map((p) => (
                  <tr key={p.id} className="hover:bg-slate-900/80">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2 font-semibold text-slate-100">
                        <Handshake className="h-4 w-4 text-emerald-400" />
                        {p.company_name}
                      </div>
                      <div className="font-mono text-[11px] text-slate-400">
                        {p.canonical_domain}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-300">{p.partner_type}</td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5 font-mono">
                        <span className="text-emerald-300">
                          ${p.wholesale_rate_usd.toFixed(0)}
                        </span>
                        <button
                          type="button"
                          disabled={busyId === p.id}
                          onClick={() =>
                            void handlePatch(p, {
                              wholesale_rate_usd:
                                p.wholesale_rate_usd === 350 ? 400 : 350,
                            })
                          }
                          className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[10px] text-slate-400 hover:text-slate-200"
                        >
                          Toggle $350/$400
                        </button>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        disabled={busyId === p.id}
                        onClick={() =>
                          void handlePatch(p, { nda_signed: !p.nda_signed })
                        }
                        className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] ${
                          p.nda_signed
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                            : "border-slate-700 bg-slate-950 text-slate-400"
                        }`}
                      >
                        {p.nda_signed && <Check className="h-3 w-3" />}
                        {p.nda_signed ? "SIGNED" : "PENDING"}
                      </button>
                    </td>
                    <td className="px-4 py-3">
                      <select
                        value={p.status}
                        disabled={busyId === p.id}
                        onChange={(e) =>
                          void handlePatch(p, { status: e.target.value })
                        }
                        className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-200"
                      >
                        {PARTNER_STATUSES.map((st) => (
                          <option key={st} value={st}>
                            {st}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="px-4 py-3 font-mono">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-bold text-slate-100">
                          {p.referrals_count}
                        </span>
                        <button
                          type="button"
                          disabled={busyId === p.id}
                          onClick={() =>
                            void handlePatch(p, {
                              referrals_count: p.referrals_count + 1,
                            })
                          }
                          className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-xs text-emerald-300 hover:bg-slate-800"
                        >
                          +1
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
