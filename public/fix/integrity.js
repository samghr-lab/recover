/* B1 (browser): shows the agent's SHA-256 from the sealed /MANIFEST.json, checks that /fix/catalog.js matches it, and verifies the manifest's Ed25519 signature
   when the browser supports it. Nothing here is a secret. The public key fingerprint must ALSO be compared with the one published off-site. */
(function () {
  var enc = new TextEncoder();
  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ("0" + b.toString(16)).slice(-2); }).join(""); }
  function canon(v) {
    if (v === null || typeof v !== "object") return JSON.stringify(v);
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    return "{" + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ":" + canon(v[k]); }).join(",") + "}";
  }
  function b64uToBytes(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; var bin = atob(s), a = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; }
  function pemToDer(pem) { var b = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, ""), bin = atob(b), a = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; }
  /* get(path) -> Promise<{ok, text, bytes}> is injectable for tests. Result: { agentSha, catalogOk, signature: "valid"|"invalid"|"absent"|"unsupported", fingerprint, version, error? } */
  function verify(get, subtle) {
    subtle = subtle || (typeof crypto !== "undefined" && crypto.subtle);
    var out = { agentSha: null, catalogOk: false, signature: "absent", fingerprint: null, version: null };
    return get("/MANIFEST.json").then(function (m) {
      if (!m.ok) { out.error = "manifest_unavailable"; return out; }
      var man; try { man = JSON.parse(m.text); } catch (e) { out.error = "manifest_unreadable"; return out; }
      var ag = man.files && man.files["public/fix/VeloDesk-Agent.ps1"], cat = man.files && man.files["public/fix/catalog.js"];
      if (!ag || !cat || typeof ag.sha256 !== "string") { out.error = "manifest_incomplete"; return out; }
      out.agentSha = ag.sha256.toUpperCase(); out.version = man.version;
      return get("/fix/catalog.js").then(function (c) {
        return (c.ok ? subtle.digest("SHA-256", c.bytes) : Promise.resolve(null)).then(function (d) {
          out.catalogOk = !!d && hex(d) === cat.sha256;
          return Promise.all([get("/MANIFEST.json.sig"), get("/assets/VeloDesk-manifest-pub.pem")]);
        });
      }).then(function (r) {
        var sig = r[0], pub = r[1];
        if (!sig.ok || !pub.ok) return out;
        var der = pemToDer(pub.text);
        return subtle.digest("SHA-256", der).then(function (fp) {
          out.fingerprint = hex(fp);
          return subtle.importKey("spki", der, { name: "Ed25519" }, false, ["verify"]).then(function (key) {
            return subtle.verify({ name: "Ed25519" }, key, b64uToBytes(sig.text.trim()), enc.encode(canon(man)));
          }).then(function (ok) { out.signature = ok ? "valid" : "invalid"; }, function () { out.signature = "unsupported"; });
        });
      }).then(function () { return out; });
    }, function () { out.error = "manifest_unavailable"; return out; });
  }
  function fetchGet(path) { return fetch(path, { cache: "no-store" }).then(function (r) { return r.ok ? r.arrayBuffer().then(function (b) { return { ok: true, bytes: b, text: new TextDecoder().decode(b) }; }) : { ok: false }; }, function () { return { ok: false }; }); }
  var api = { verify: verify, canon: canon };
  if (typeof window !== "undefined") { window.VDIntegrity = api; api.run = function () { return verify(fetchGet); }; }
  if (typeof module !== "undefined") module.exports = api;
})();
