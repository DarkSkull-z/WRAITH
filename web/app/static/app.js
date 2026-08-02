/* WRAITH dashboard — vanilla JS, no frameworks.
 *
 * Watches a job's SSE event stream and appends progress lines to the log,
 * then reloads the page once the scan completes so findings render server-side.
 */
const WraithJob = {
  watch(jobId, status) {
    const log = document.getElementById("progress");
    if (!log) return;
    if (status === "done" || status === "error") return; // nothing to stream

    const append = (text, cls) => {
      const line = document.createElement("div");
      line.className = "line " + (cls || "");
      line.textContent = text;
      log.appendChild(line);
      log.scrollTop = log.scrollHeight;
    };

    append("connecting…", "phase");

    const es = new EventSource(`/jobs/${jobId}/events`);
    es.onmessage = (e) => {
      let ev;
      try { ev = JSON.parse(e.data); } catch { return; }
      const type = ev.type || "";
      const phase = ev.phase ? `[${ev.phase}] ` : "";
      const msg = ev.message || "";
      if (type === "done") {
        append(`${phase}${msg}`, "phase");
        es.close();
        // reload to show findings
        setTimeout(() => location.reload(), 600);
        return;
      }
      if (type === "error" || (ev.raw && /error/i.test(msg))) {
        append(`${phase}${msg}`, "err");
      } else if (type === "hit") {
        append(`${phase}${msg}`, "hit");
      } else {
        append(`${phase}${msg}`, "phase");
      }
    };
    es.onerror = () => {
      append("connection lost — retrying…", "err");
    };
  },
};

// expose globally
window.WraithJob = WraithJob;
