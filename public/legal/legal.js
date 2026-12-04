(function(){
 var L="en";
 try{L=new URLSearchParams(location.search).get("lang")||localStorage.getItem("vd_lang")||"en"}catch(e){}
 if(["en","fr","ar"].indexOf(L)<0)L="en";
 function show(l){
  document.querySelectorAll(".lg").forEach(function(d){d.classList.toggle("on",d.dataset.l===l)});
  document.documentElement.lang=l;document.documentElement.dir=l==="ar"?"rtl":"ltr";
  try{localStorage.setItem("vd_lang",l)}catch(e){}
 }
 document.querySelectorAll(".lang button").forEach(function(b){b.onclick=function(){show(b.dataset.lang)}});
 show(L);
})();
