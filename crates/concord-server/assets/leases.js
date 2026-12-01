// The lease line of the guest page: which job holds the guest, and until
// when; an admin may break a lease that is stale. Same rule as app.js: every
// byte from the server reaches the page as text, never as markup.
//
// The top half is pure, so `node --test` can exercise it; the panel factory
// at the end takes the page's helpers instead of reaching for globals.

export const LEASES_PATH = "/api/v1/leases";
// The page repaints every second; the lease list is asked for this often.
export const RELOAD_MS = 5000;

export function leasePath(host, vmid) {
  return `${LEASES_PATH}/${encodeURIComponent(host)}/${encodeURIComponent(vmid)}`;
}

// A failure carries no data, so an earlier copy cannot stand in for it.
export function leasesResult(status, body) {
  if (status >= 200 && status < 300 && body && Array.isArray(body.leases)) return { data: body.leases, error: null };
  const why = body && typeof body.error === "string" ? body.error : status ? "HTTP " + status : "no answer from the controller";
  return { data: null, error: why };
}

// The guest's lease that still holds it: an expired one holds nothing.
export function leaseFor(leases, host, vmid) {
  const l = (leases || []).find((x) => x.host === host && String(x.vmid) === String(vmid));
  return l && !l.expired ? l : null;
}

function left(expires, nowSecs) {
  const s = Math.max(0, expires - nowSecs);
  if (s >= 3600) return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
  if (s >= 60) return Math.floor(s / 60) + "m " + (s % 60) + "s";
  return s + "s";
}

// "Held for oci-update by this Concord (job j1) for another 8m 20s."
export function leaseText(l, nowSecs) {
  const who = l.mine ? "this Concord" : "another Concord (" + l.instance + ")";
  return `Held for ${l.purpose} by ${who} (job ${l.job}), for another ${left(l.expires, nowSecs)} unless it is renewed.`;
}

// Why a lease cannot be broken from here: this Concord's own work (a running
// job, or an update whose journal still exists) still holds the guest.
export const LIVE_REASON = "This Concord's own work still holds the guest: a running job (wait for it to end) or an update whose journal still exists (finish it with commit, rollback or recover). Breaking the lease would only unprotect it. Once the journal is gone, breaking it releases the guest.";

export function breakConfirmText(l) {
  return `Break the ${l.purpose} lease on ${l.host}/${l.vmid}?\n\nThis frees the guest for other work at once. If the job holding it is still running it is NOT stopped, and the two can then work on the guest together. Break a lease only when you know its job is gone.`;
}

export function createLeasePanel(deps) {
  const { h, replace, api, json, host, vmid } = deps;
  const box = h("div");
  const state = { lease: null, error: null, busy: false, loading: false, loadedAt: 0, notice: null };

  async function load() {
    try {
      const r = await api(LEASES_PATH);
      const o = leasesResult(r.status, await json(r));
      state.lease = o.data ? leaseFor(o.data, host, vmid) : null;
      state.error = o.error;
    } catch (e) {
      // Unauthorized has already signed the page out.
      state.lease = null;
      state.error = "no answer from the controller";
    }
    state.loadedAt = Date.now();
  }

  async function breakIt() {
    const l = state.lease;
    if (!l || state.busy || !deps.confirm(breakConfirmText(l))) return;
    state.busy = true; state.notice = null; paint();
    try {
      const r = await api(leasePath(host, vmid), { method: "DELETE" });
      if (r.status >= 200 && r.status < 300) {
        state.notice = { cls: "ok", text: "Lease broken." };
      } else {
        const b = await json(r);
        const why = b && typeof b.error === "string" ? b.error : "HTTP " + r.status;
        state.notice = { cls: "bad", text: "Not broken: " + why + (/[.!?]$/.test(why) ? "" : ".") };
      }
      await load();
    } catch (e) {
      state.notice = { cls: "bad", text: "Not broken: no answer from the controller." };
    }
    state.busy = false;
    paint();
  }

  function paint() {
    const l = state.lease;
    const admin = !!deps.user() && deps.user().role === "admin";
    if (!l) {
      replace(box,
        state.error ? h("p", { class: "banner warn", text: "Leases could not be loaded: " + state.error + "." }) : null,
        state.notice ? h("p", { class: state.notice.cls, role: "status", text: state.notice.text }) : null);
      return;
    }
    replace(box, h("section", { class: "card", "aria-label": "Lease" },
      h("h2", { text: "Held" }),
      h("p", { class: "banner warn" }, h("strong", { text: "◆ Busy. " }), leaseText(l, deps.now())),
      admin ? h("button", { type: "button", class: "quiet", disabled: state.busy || !!l.live, title: l.live ? LIVE_REASON : undefined, text: "Break lease…", onclick: breakIt }) : null,
      admin && l.live ? h("p", { class: "muted", text: LIVE_REASON }) : null,
      state.notice ? h("p", { class: state.notice.cls, role: "status", text: state.notice.text }) : null));
  }

  return {
    el: box,
    // Called on every page repaint (each second); the list is fetched at most every RELOAD_MS.
    async update() {
      if (state.busy || state.loading) return;
      if (state.loadedAt && Date.now() - state.loadedAt < RELOAD_MS) { paint(); return; }
      state.loading = true;
      try { await load(); } finally { state.loading = false; }
      paint();
    },
  };
}
