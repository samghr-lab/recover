"use strict";
/* Shows the policy in the visitor's language (same vd_lang choice as the rest of the site). */
(function(){var L=["en","fr","ar"],cur="en";
 try{var s=localStorage.getItem("vd_lang");if(L.indexOf(s)>=0)cur=s;else{var n=(navigator.language||"en").slice(0,2);if(L.indexOf(n)>=0)cur=n}}catch(e){}
 function show(l){cur=l;document.documentElement.lang=l;document.documentElement.dir=l==="ar"?"rtl":"ltr";
  document.querySelectorAll(".pl").forEach(function(d){d.hidden=d.getAttribute("lang")!==l});
  document.querySelectorAll(".lang button").forEach(function(b){b.setAttribute("aria-pressed",String(b.dataset.lang===l))})}
 document.querySelectorAll(".lang button").forEach(function(b){b.onclick=function(){try{localStorage.setItem("vd_lang",b.dataset.lang)}catch(e){}show(b.dataset.lang)}});
 show(cur)})();
