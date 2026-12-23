// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Проверка подписи прямо в браузере читателя: SHA-256 и Ed25519 — встроенной криптографией браузера (WebCrypto),
// ML-DSA-87 (FIPS 204) — открытой библиотекой @noble/post-quantum. Наш сервер в проверке не участвует:
// браузер скачивает подписанные байты и подпись и проверяет их сам. Общий файл трёх проектов CODE Eternal.
(function () {
  // Библиотека лежит рядом с этим файлом, а не на чужом CDN: подменённый CDN мог бы сам ответить «подпись верна».
  const NOBLE = new URL("noble-ml-dsa-0.8.0.js", (document.currentScript && document.currentScript.src) || document.baseURI).href;
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const hex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
  const toHex = (u) => Array.from(u).map((x) => x.toString(16).padStart(2, "0")).join("");
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
  let noble = null;
  async function loadNoble() {
    if (noble) return noble;
    try { noble = await import(NOBLE); return noble; } catch (e) { throw new Error("could not load @noble/post-quantum"); }
  }
  async function check(data, sig, flip) {
    const steps = [];
    const sha = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
    steps.push(["SHA-256 of the signed bytes matches the one in the signature", sha === sig.sha256, sha.slice(0, 16) + "…"]);
    let ed = false;
    try {
      const k = await crypto.subtle.importKey("raw", hex(sig.ed25519_public), {name: "Ed25519"}, false, ["verify"]);
      ed = await crypto.subtle.verify({name: "Ed25519"}, k, hex(sig.ed25519_signature), data);
    } catch (e) { ed = "your browser has no Ed25519 in WebCrypto"; }
    steps.push(["Ed25519 signature (classical)", ed, "public key " + sig.ed25519_public.slice(0, 16) + "…"]);
    let pq = "no post-quantum signature in this file";
    if (sig.pq_signature_b64) {
      const m = await loadNoble();
      const s = b64(sig.pq_signature_b64);
      if (flip) s[100] ^= 0x01;   // один испорченный байт в середине подписи
      const alg = {"ML-DSA-87": m.ml_dsa87, "ML-DSA-65": m.ml_dsa65}[sig.pq_alg || "ML-DSA-87"];
      try { pq = alg.verify(s, data, b64(sig.pq_public_b64)); } catch (e) { pq = false; }
      steps.push([(sig.pq_alg || "ML-DSA-87") + " signature (post-quantum, FIPS 204)" + (flip ? " — with one byte flipped" : ""), pq,
                  s.length + "-byte signature, " + b64(sig.pq_public_b64).length + "-byte public key"]);
    }
    return steps;
  }
  window.PQVerify = {
    mount(el, opt) {
      el.innerHTML = '<button type="button" class="pqv-go">Verify the signature in my browser</button> ' +
        '<button type="button" class="pqv-flip">Flip one byte of the ML-DSA-87 signature and verify again</button>' +
        '<div class="pqv-out" aria-live="polite"></div>';
      const out = el.querySelector(".pqv-out");
      const run = async (flip) => {
        out.textContent = "Downloading the signed bytes and checking them here, in your browser…";
        try {
          const get = (v, bytes) => typeof v === "function" ? Promise.resolve(v())
            : fetch(v, {cache: "no-store"}).then((r) => bytes ? r.arrayBuffer().then((b) => new Uint8Array(b)) : r.json());
          const [data, sig] = await Promise.all([get(opt.canonical, true), get(opt.signature, false)]);
          if (!data || !sig) throw new Error(opt.empty || "nothing to verify yet");
          const s = sig.signature || sig.receipt || sig;
          const steps = await check(data, s, flip);
          if (opt.pinned) {   // подпись верна — но тем ли ключом? Сверяем с ключами, опубликованными в репозитории проекта
            let same = false, note = opt.pinnedLabel || opt.pinned;
            try {
              const pin = typeof opt.pinned === "function" ? await opt.pinned() : await fetch(opt.pinned, {cache: "no-store"}).then((r) => r.json());
              same = pin.ed25519_public === s.ed25519_public && (!pin.pq_public_b64 || pin.pq_public_b64 === s.pq_public_b64);
            } catch (e) { same = "published keys could not be loaded"; }
            steps.push(["Signed with the project's published keys, not with someone else's key pair", same, note]);
          }
          const all = steps.every((x) => x[1] === true);
          let h = '<p class="pqv-verdict ' + (all ? "ok" : "bad") + '">' + (all ? "✔ VALID — both signatures verify" : "✘ REJECTED — the file is accepted only if every signature verifies") + "</p><ul>";
          for (const [name, ok, note] of steps) h += "<li>" + (ok === true ? "✔ " : "✘ ") + esc(name) + ' <span class="pqv-note">' + esc(ok === true || ok === false ? note : ok) + "</span></li>";
          h += "</ul>";
          if (opt.fields) {
            const body = JSON.parse(new TextDecoder().decode(data));
            h += '<p class="pqv-note">Signed values, read from the verified bytes: ' + opt.fields.map((f) => esc(f) + " = " + esc(f.split(".").reduce((o, k) => (o || {})[k], body))).join(" · ") + "</p>";
          }
          out.innerHTML = h;
        } catch (e) { out.textContent = "Check failed to run: " + e.message; }
      };
      el.querySelector(".pqv-go").onclick = () => run(false);
      el.querySelector(".pqv-flip").onclick = () => run(true);
    },
  };
})();
