// Generates /fr/ and /ar/ static home pages from public/index.html + the dictionary in home.js (run: node tools/build-lang.mjs)
import fs from "node:fs"; import vm from "node:vm";
const js = fs.readFileSync("public/assets/home.js", "utf8");
const end = js.indexOf('let lang = "en"');
const T = new vm.Script("(function(){" + js.slice(0, end) + ";return T})()").runInNewContext({ window: {}, document: {}, navigator: {}, localStorage: {} });
const strip = (h) => h.replace(/<link rel="canonical"[^>]*>\n?|<link rel="alternate" hreflang[^>]*>\n?/g, "");
const base = strip(fs.readFileSync("public/index.html", "utf8"));
const SITE = "https://velodesk-it.netlify.app";
const esc = (v) => String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
const metaT = { fr: ["VeloDesk IT | Audit de sécurité Microsoft 365 et aide informatique, Tunisie", "Audit de sécurité Microsoft 365 et Entra ID en Tunisie et au Maghreb : scan gratuit, support à distance. Outils IA gratuits pour réparer votre PC et vous préparer aux entretiens, plus support informatique à distance, gestion des identités et conseils de migration cloud pour les PME."], ar: ["VeloDesk IT | دعم تقني للأفراد والشركات", "أدوات ذكاء اصطناعي مجانية لإصلاح حاسوبك والتدرب على المقابلات، مع دعم تقني عن بُعد وإدارة الهويات وإرشاد الانتقال إلى السحابة للشركات الصغيرة والمتوسطة."] };
const hre = (l) => `<link rel="alternate" hreflang="${l}" href="${SITE}${l === "en" ? "/" : "/" + l + "/"}">`;
function make(lang) {
  const d = T[lang]; let s = base;
  s = s.replace(/(<[^>]*\sdata-i18n="([^"]+)"[^>]*>)([\s\S]*?)(<\/)/g, (m, open, key, inner, close) => (typeof d[key] === "string" && !/</.test(inner) ? open + esc(d[key]) + close : m));
  s = s.replace(/(<[^>]*)\sdata-i18n-ph="([^"]+)"([^>]*>)/g, (m, a, key, b) => (d[key] ? (a + b).replace(/placeholder="[^"]*"/, `placeholder="${esc(d[key])}"`) .replace(/>$/, ` data-i18n-ph="${key}">`) : m));
  s = s.replace(/<html[^>]*>/, `<html lang="${lang}" dir="${lang === "ar" ? "rtl" : "ltr"}" data-static="1" data-lock="${lang}">`);
  s = s.replace(/<title>.*?<\/title>/, `<title>${esc(metaT[lang][0])}</title>`);
  s = s.replace(/<meta name="description" content="[^"]*">/, `<meta name="description" content="${esc(metaT[lang][1])}">`);
  s = s.replace(/<meta property="og:title" content="[^"]*">/, `<meta property="og:title" content="${esc(metaT[lang][0])}">`).replace(/<meta property="og:description" content="[^"]*">/, `<meta property="og:description" content="${esc(metaT[lang][1])}">`);
  s = s.replace("</head>", `<link rel="canonical" href="${SITE}/${lang}/">\n${hre("en")}\n${hre("fr")}\n${hre("ar")}\n<link rel="alternate" hreflang="x-default" href="${SITE}/">\n</head>`);
  fs.mkdirSync(`public/${lang}`, { recursive: true }); fs.writeFileSync(`public/${lang}/index.html`, s);
}
// English original gets canonical + hreflang too (idempotent)
let en = base.replace(/<link rel="canonical"[^>]*>\n?|<link rel="alternate" hreflang[^>]*>\n?/g, "");
en = en.replace("</head>", `<link rel="canonical" href="${SITE}/">\n${hre("en")}\n${hre("fr")}\n${hre("ar")}\n<link rel="alternate" hreflang="x-default" href="${SITE}/">\n</head>`);
fs.writeFileSync("public/index.html", en);
make("fr"); make("ar");
const urls = ["/", "/fr/", "/ar/", "/fix/", "/coach/", "/demo/", "/audit/", "/migration/", "/health/", "/legal/"];
fs.writeFileSync("public/sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map((u) => `<url><loc>${SITE}${u}</loc></url>`).join("\n")}\n</urlset>\n`);
fs.writeFileSync("public/robots.txt", `User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: ${SITE}/sitemap.xml\n`);
console.log("built fr, ar, sitemap, robots");
